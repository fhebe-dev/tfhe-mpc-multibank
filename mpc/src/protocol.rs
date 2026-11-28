use crate::ot::{OtBit, OtReceiver, OtSender};
use crate::CollabError;
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroize;

/// Institution-local Boolean input; no raw-bit getter or formatting API.
pub struct EvidenceBit(pub(crate) bool);

impl EvidenceBit {
    pub fn new(bit: bool) -> Self { Self(bit) }
}

/// B -> A only. This is an in-memory delivery value, not a persisted artifact.
pub struct MaskShare(bool);
/// C -> A only. This is an in-memory delivery value, not a persisted artifact.
pub struct MaskedShare(bool);

/// Authorized aggregate, revealed only by the A reconstruction entry point.
pub struct Corroboration(bool);

impl Corroboration {
    pub fn is_corroborated(&self) -> bool { self.0 }
}

pub struct BankA;
pub struct BankB;
pub struct BankC;

trait MaskSource {
    fn next_mask(&mut self) -> Result<bool, CollabError>;
}

struct OsMaskSource;

impl MaskSource for OsMaskSource {
    fn next_mask(&mut self) -> Result<bool, CollabError> {
        let mut bytes = [0u8; 1];
        let status = OsRng.try_fill_bytes(&mut bytes);
        let mask = bytes[0] & 1 == 1;
        bytes.zeroize();
        status.map_err(|_| CollabError::EntropyUnavailable)?;
        Ok(mask)
    }
}

impl BankB {
    /// Production path always samples a fresh OS-random mask. Returns only
    /// B's delivery value for Bank A, after the OT send succeeds.
    pub fn contribute(
        evidence: EvidenceBit,
        sender: &mut impl OtSender,
    ) -> Result<MaskShare, CollabError> {
        Self::contribute_with_mask_source(evidence, sender, &mut OsMaskSource)
    }

    // Private dependency injection; fixed/sequence mask implementations exist
    // only in the cfg(test) module. No caller-controlled production mask API.
    fn contribute_with_mask_source(
        evidence: EvidenceBit,
        sender: &mut impl OtSender,
        masks: &mut impl MaskSource,
    ) -> Result<MaskShare, CollabError> {
        let r = masks.next_mask()?;
        sender.send([OtBit(r ^ evidence.0), OtBit(r ^ true)])?;
        Ok(MaskShare(r))
    }
}

impl BankC {
    /// C's selected masked value is returned only for delivery to Bank A.
    pub fn contribute(
        evidence: EvidenceBit,
        receiver: &mut impl OtReceiver,
    ) -> Result<MaskedShare, CollabError> {
        let selected = receiver.receive(evidence)?;
        Ok(MaskedShare(selected.0))
    }
}

impl BankA {
    /// Consumes both deliveries. No subset/default-share reconstruction API.
    pub fn reconstruct(mask: MaskShare, masked: MaskedShare) -> Corroboration {
        Corroboration(mask.0 ^ masked.0)
    }
}

// Stage 03-only private bridge. The reviewed computations above are unchanged.
impl MaskShare {
    pub(crate) fn into_wire(self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(vec![u8::from(self.0)])
    }
    pub(crate) fn from_verified_wire(bytes: &[u8]) -> Result<Self, crate::Error> {
        match bytes { [0] => Ok(Self(false)), [1] => Ok(Self(true)), _ => Err(crate::Error::Encoding) }
    }
}
impl MaskedShare {
    pub(crate) fn into_wire(self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(vec![u8::from(self.0)])
    }
    pub(crate) fn from_verified_wire(bytes: &[u8]) -> Result<Self, crate::Error> {
        match bytes { [0] => Ok(Self(false)), [1] => Ok(Self(true)), _ => Err(crate::Error::Encoding) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ot::dummy;
    use std::thread;

    struct FixedMask(bool);
    impl MaskSource for FixedMask {
        fn next_mask(&mut self) -> Result<bool, CollabError> { Ok(self.0) }
    }

    // Trusted test driver knows all synthetic fixtures. It is deliberately
    // confined to cfg(test); no combined application API accepts both bits.
    fn check_case<S, R>(
        mut sender: S, mut receiver: R,
        eb: bool, ec: bool, mask: bool, expected: bool,
    ) -> Result<(), CollabError>
    where S: OtSender + Send + 'static, R: OtReceiver {
        let worker = thread::spawn(move || {
            BankB::contribute_with_mask_source(
                EvidenceBit::new(eb), &mut sender, &mut FixedMask(mask),
            )
        });
        let from_c = BankC::contribute(EvidenceBit::new(ec), &mut receiver);
        let from_b = worker.join().map_err(|_| CollabError::SenderThreadPanicked);
        let from_b = from_b??;
        let from_c = from_c?;
        let result = BankA::reconstruct(from_b, from_c);
        assert!(result.is_corroborated() == expected, "OR matrix row mismatch");
        Ok(())
    }

    // Expected outputs are literal truth-table fixtures, independent of the
    // production masked-OR formulas. Eight separate rows per backend.
    macro_rules! matrix_row {
        ($dummy:ident, $real:ident, $b:expr, $c:expr, $r:expr, $expected:expr) => {
            #[test]
            fn $dummy() -> Result<(), CollabError> {
                let (sender, receiver) = dummy::pair();
                check_case(sender, receiver, $b, $c, $r, $expected)
            }
            #[cfg(unix)]
            #[test]
            fn $real() -> Result<(), CollabError> {
                let (sender, receiver) = crate::ot::swanky::pair()?;
                check_case(sender, receiver, $b, $c, $r, $expected)
            }
        };
    }

    matrix_row!(dummy_00_r0, real_00_r0, false, false, false, false);
    matrix_row!(dummy_00_r1, real_00_r1, false, false, true,  false);
    matrix_row!(dummy_01_r0, real_01_r0, false, true,  false, true);
    matrix_row!(dummy_01_r1, real_01_r1, false, true,  true,  true);
    matrix_row!(dummy_10_r0, real_10_r0, true,  false, false, true);
    matrix_row!(dummy_10_r1, real_10_r1, true,  false, true,  true);
    matrix_row!(dummy_11_r0, real_11_r0, true,  true,  false, true);
    matrix_row!(dummy_11_r1, real_11_r1, true,  true,  true,  true);

    #[test]
    fn b_constructs_exact_frozen_messages_and_draws_each_time() -> Result<(), CollabError> {
        struct SequenceMask { calls: usize }
        impl MaskSource for SequenceMask {
            fn next_mask(&mut self) -> Result<bool, CollabError> {
                let bit = match self.calls {
                    0 => false, 1 => true, 2 => false, 3 => true,
                    _ => panic!("unexpected mask request"),
                };
                self.calls += 1;
                Ok(bit)
            }
        }
        struct ExpectPair(bool, bool);
        impl OtSender for ExpectPair {
            fn send(&mut self, messages: [OtBit; 2]) -> Result<(), CollabError> {
                let [zero, one] = messages;
                assert!(zero.0 == self.0 && one.0 == self.1, "sender formula mismatch");
                Ok(())
            }
        }
        let mut masks = SequenceMask { calls: 0 };
        // Literal expected pairs ensure an alternative correct-OR formula
        // cannot accidentally replace the frozen construction.
        for (eb, m0, m1) in [
            (false, false, true), (false, true, false),
            (true, true, true), (true, false, false),
        ] {
            let delivery = BankB::contribute_with_mask_source(
                EvidenceBit::new(eb), &mut ExpectPair(m0, m1), &mut masks,
            )?;
            drop(delivery);
        }
        assert!(masks.calls == 4, "one new mask required per contribution");
        Ok(())
    }

    #[test]
    fn entropy_failure_prevents_ot_send_and_share_release() {
        struct FailedEntropy;
        impl MaskSource for FailedEntropy {
            fn next_mask(&mut self) -> Result<bool, CollabError> {
                Err(CollabError::EntropyUnavailable)
            }
        }
        struct MustNotSend;
        impl OtSender for MustNotSend {
            fn send(&mut self, _: [OtBit; 2]) -> Result<(), CollabError> {
                panic!("send attempted after entropy failure")
            }
        }
        assert!(matches!(BankB::contribute_with_mask_source(
            EvidenceBit::new(false), &mut MustNotSend, &mut FailedEntropy,
        ), Err(CollabError::EntropyUnavailable)));
    }

    #[test]
    fn ot_failure_prevents_share_release() {
        struct FailedSender;
        impl OtSender for FailedSender {
            fn send(&mut self, _: [OtBit; 2]) -> Result<(), CollabError> {
                Err(CollabError::EndpointAlreadyUsed)
            }
        }
        struct FailedReceiver;
        impl OtReceiver for FailedReceiver {
            fn receive(&mut self, _: EvidenceBit) -> Result<OtBit, CollabError> {
                Err(CollabError::EndpointAlreadyUsed)
            }
        }
        assert!(matches!(BankB::contribute_with_mask_source(
            EvidenceBit::new(true), &mut FailedSender, &mut FixedMask(false),
        ), Err(CollabError::EndpointAlreadyUsed)));
        assert!(matches!(BankC::contribute(EvidenceBit::new(false), &mut FailedReceiver),
            Err(CollabError::EndpointAlreadyUsed)));
    }

    fn production_smoke<S, R>(mut sender: S, mut receiver: R) -> Result<(), CollabError>
    where S: OtSender + Send + 'static, R: OtReceiver {
        let worker = thread::spawn(move || BankB::contribute(EvidenceBit::new(false), &mut sender));
        let from_c = BankC::contribute(EvidenceBit::new(true), &mut receiver);
        let from_b = worker.join().map_err(|_| CollabError::SenderThreadPanicked);
        let result = BankA::reconstruct(from_b??, from_c?);
        assert!(result.is_corroborated(), "production entropy path OR mismatch");
        Ok(())
    }

    #[test]
    fn dummy_production_os_mask_path() -> Result<(), CollabError> {
        let (sender, receiver) = dummy::pair();
        production_smoke(sender, receiver)
    }

    #[cfg(unix)]
    #[test]
    fn real_production_os_mask_path() -> Result<(), CollabError> {
        let (sender, receiver) = crate::ot::swanky::pair()?;
        production_smoke(sender, receiver)
    }
}
