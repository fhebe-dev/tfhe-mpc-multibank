//! Bounded application encoding, not a cryptographic primitive.
use crate::Error;
use sha2::{Digest, Sha256};

pub(crate) fn hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    for part in parts { h.update(part); }
    h.finalize().into()
}
pub(crate) fn identifier(s: &str) -> Result<(), Error> {
    if s.is_empty() || s.len() > 64 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)) {
        return Err(Error::Encoding);
    }
    Ok(())
}
pub(crate) fn text(out: &mut Vec<u8>, s: &str) -> Result<(), Error> {
    identifier(s)?;
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}
pub(crate) struct Reader<'a> { input: &'a [u8], position: usize }
impl<'a> Reader<'a> {
    pub(crate) fn new(input: &'a [u8], max: usize) -> Result<Self, Error> {
        if input.len() > max { return Err(Error::Encoding); }
        Ok(Self { input, position: 0 })
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.position.checked_add(n).ok_or(Error::Encoding)?;
        let b = self.input.get(self.position..end).ok_or(Error::Encoding)?;
        self.position = end;
        Ok(b)
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, Error> { Ok(self.array::<1>()?[0]) }
    pub(crate) fn u16(&mut self) -> Result<u16, Error> { Ok(u16::from_be_bytes(self.array()?)) }
    pub(crate) fn u32(&mut self) -> Result<u32, Error> { Ok(u32::from_be_bytes(self.array()?)) }
    pub(crate) fn u64(&mut self) -> Result<u64, Error> { Ok(u64::from_be_bytes(self.array()?)) }
    pub(crate) fn text(&mut self) -> Result<String, Error> {
        let n = self.u16()? as usize;
        if n == 0 || n > 64 { return Err(Error::Encoding); }
        let s = std::str::from_utf8(self.take(n)?).map_err(|_| Error::Encoding)?;
        identifier(s)?;
        Ok(s.to_owned())
    }
    pub(crate) fn end(self) -> Result<(), Error> {
        if self.position == self.input.len() { Ok(()) } else { Err(Error::Encoding) }
    }
}
pub(crate) fn hex(b: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(b.len() * 2);
    for &v in b { out.push(HEX[(v >> 4) as usize] as char); out.push(HEX[(v & 15) as usize] as char); }
    out
}
