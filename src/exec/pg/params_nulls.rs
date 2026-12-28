//! Params that hold no value: how the driver sends a NULL whose type is not
//! known, and an array of nothing but NULLs of a type that is.

use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::types::Oid;
use sqlx::postgres::{PgArgumentBuffer, PgTypeInfo, PgTypeKind};
use sqlx::{Encode, Postgres, Type};

/// An array of so many NULLs, and of nothing else.
#[derive(Debug, Clone, PartialEq)]
pub(in super::super) struct NullArray {
    pub(super) array: PgTypeInfo,
    element: Oid,
    count: usize,
}

impl NullArray {
    /// `None` when `array` is not the type of one.
    pub(in super::super) fn of(array: &PgTypeInfo, count: usize) -> Option<Self> {
        let PgTypeKind::Array(element) = array.kind() else {
            return None;
        };
        Some(Self {
            array: array.clone(),
            element: element.oid()?,
            count,
        })
    }
}

impl Type<Postgres> for NullArray {
    fn type_info() -> PgTypeInfo {
        UntypedNull::type_info()
    }
}

impl Encode<'_, Postgres> for NullArray {
    fn produces(&self) -> Option<PgTypeInfo> {
        Some(self.array.clone())
    }

    /// As `array_recv` reads it: dimensions, whether there are NULLs, the type
    /// of the elements; for the one dimension its length and its first index;
    /// then each element's length, -1 for a NULL.
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        let some = i32::from(self.count > 0);
        buf.extend(some.to_be_bytes());
        buf.extend(some.to_be_bytes());
        buf.extend(self.element.0.to_be_bytes());
        if self.count > 0 {
            buf.extend(i32::try_from(self.count)?.to_be_bytes());
            buf.extend(1_i32.to_be_bytes());
            for _ in 0..self.count {
                buf.extend((-1_i32).to_be_bytes());
            }
        }
        Ok(IsNull::No)
    }
}

/// A NULL declared with type OID 0, "unspecified": the server infers the
/// type from the placeholder's use. Only a NULL may go untyped — it has no
/// bytes for the inferred type's binary input to misread.
pub(super) struct UntypedNull;

impl Type<Postgres> for UntypedNull {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(0))
    }
}

impl Encode<'_, Postgres> for UntypedNull {
    fn encode_by_ref(&self, _buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        Ok(IsNull::Yes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_array_type_is_one_of_an_array() {
        let integers = <Vec<i32> as Type<Postgres>>::type_info();
        let of = NullArray::of(&integers, 2).expect("an array");
        let mut buf = PgArgumentBuffer::default();
        assert!(matches!(of.encode_by_ref(&mut buf), Ok(IsNull::No)));
        let words = [1, 1, 23, 2, 1, -1, -1_i32];
        assert_eq!(buf[..], words.map(i32::to_be_bytes).concat());
        assert_eq!(
            NullArray::of(&<i32 as Type<Postgres>>::type_info(), 2),
            None
        );
    }
}
