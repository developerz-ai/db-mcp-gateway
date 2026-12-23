//! The arguments the bounds are computed from — a range's indexes, a
//! `LIMIT`, a `COUNT` — must be integers as the gateway reads them. Sent on
//! unread, one is the server's to interpret, and servers differ: Dragonfly
//! accepts `" 400000"` where Redis refuses it, which would put a range past
//! every bound.

use super::RejectReason;

/// The earliest an option can stand, after `LPOS key element`. In a range
/// that place is still a bound, and no valid bound is spelled like an option.
const FIRST_OPTION: usize = 2;

/// Refuse `args` whose bounding arguments are not plain integers.
pub(super) fn check_integers(command: &'static str, args: &[String]) -> Result<(), RejectReason> {
    let refuse = |what| Err(RejectReason::NonInteger { command, what });
    let integer_at = |at: usize| args.get(at).is_none_or(|arg| arg.parse::<i64>().is_ok());
    // An option's value `after` places behind each `option`.
    let option_is_integer = |option: &str, after: usize| {
        (0..args.len())
            .skip(FIRST_OPTION)
            .filter(|at| args[*at].eq_ignore_ascii_case(option))
            .all(|at| integer_at(at + after))
    };
    match command {
        "ZRANGE" if by_value(args) => {}
        "LRANGE" | "ZRANGE" | "ZREVRANGE" | "GETRANGE" | "SUBSTR"
            if !(integer_at(1) && integer_at(2)) =>
        {
            return refuse("its start and stop");
        }
        // A missing count is a random member; the executor clamps a given one.
        "HRANDFIELD" | "SRANDMEMBER" | "ZRANDMEMBER" if !integer_at(1) => {
            return Err(RejectReason::NonIntegerCount(command));
        }
        "XRANGE" | "XREVRANGE" if !option_is_integer("COUNT", 1) => return refuse("COUNT"),
        "LPOS" if !(option_is_integer("COUNT", 1) && option_is_integer("MAXLEN", 1)) => {
            return refuse("COUNT and MAXLEN");
        }
        _ => {}
    }
    let limited = command.starts_with("ZRANGE") || command.starts_with("ZREVRANGE");
    if limited && !(option_is_integer("LIMIT", 1) && option_is_integer("LIMIT", 2)) {
        return refuse("LIMIT's offset and count");
    }
    Ok(())
}

/// `ZRANGE … BYSCORE|BYLEX` ranges by value, not index.
pub(in crate::exec::redis) fn by_value(args: &[String]) -> bool {
    args.iter()
        .skip(3)
        .any(|a| a.eq_ignore_ascii_case("BYSCORE") || a.eq_ignore_ascii_case("BYLEX"))
}
