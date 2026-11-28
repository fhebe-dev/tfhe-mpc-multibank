Stage 04 API boundary controls. These documentation tests compile as external users.

```
use stage03_collaboration::{InstitutionKey,SignedMaskDelivery,SignedMaskedDelivery};
fn public_types(_:Option<InstitutionKey>,_:Option<SignedMaskDelivery>,_:Option<SignedMaskedDelivery>) {}
```

```compile_fail
use stage03_collaboration::InstitutionKey;
fn disclose(k:InstitutionKey) { println!("{:?}",k); }
```

```compile_fail
use stage03_collaboration::SignedMaskDelivery;
fn disclose(k:SignedMaskDelivery) { println!("{:?}",k); }
```

```compile_fail
use stage03_collaboration::SignedMaskedDelivery;
fn disclose(k:SignedMaskedDelivery) { println!("{:?}",k); }
```

```compile_fail
use stage03_collaboration::InstitutionKey;
fn forge(k:InstitutionKey) { let _=k.sign_for_test(b"domain",b"body"); }
```

```compile_fail
use stage03_collaboration::protocol::MaskShare;
```

```compile_fail
use stage03_collaboration::MaskShare;
```

```compile_fail
use stage03_collaboration::MaskedShare;
```
