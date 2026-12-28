use super::*;

/// `left symbol right`, with `x` and `y` on its sides.
fn told(left: &str, symbol: &str, right: &str, sides: &Sides) -> String {
    let given = Given::Operator {
        left: Some(left.to_owned()),
        symbol: symbol.to_owned(),
        right: right.to_owned(),
    };
    let told = mended(&given, sides);
    let types = format!("the types are {left} {symbol} {right}");
    assert_eq!(told[0], types);
    told[1..].join("; ")
}

/// Every cast told here is one Postgres takes: `pg_advice_real_db` runs them.
#[test]
fn an_operator_is_told_the_cast_it_has() {
    let sides = Sides {
        left: Some("t.a".to_owned()),
        right: Some("$1".to_owned()),
        ..Sides::default()
    };
    for (left, symbol, right, want) in [
        (
            "character varying",
            "=",
            "bigint",
            "cast one side: t.a::bigint, or $1::text",
        ),
        (
            "integer",
            "<",
            "text",
            "cast one side: $1::integer, or t.a::text",
        ),
        ("uuid", "=", "text", "cast one side: $1::uuid, or t.a::text"),
        (
            "text",
            "=",
            "app.mood",
            "cast one side: t.a::app.mood, or $1::text",
        ),
        (
            "jsonb",
            "=",
            "integer",
            "take the value as text and cast that: (doc ->> 'key')::integer",
        ),
        (
            "text",
            "=",
            "jsonb",
            "take the value as text: doc ->> 'key', not doc -> 'key'",
        ),
        ("boolean", "=", "integer", "compare with true or false"),
        ("uuid", "~~", "unknown", "a pattern matches text: t.a::text"),
        (
            "app.mood",
            "!~~*",
            "unknown",
            "a pattern matches text: t.a::text",
        ),
        (
            "text",
            "~",
            "integer",
            "a pattern is a string: put it in quotes",
        ),
        (
            "json",
            "@>",
            "unknown",
            "jsonb has more operators than json: t.a::jsonb",
        ),
        (
            "json",
            "=",
            "unknown",
            "jsonb has more operators than json: t.a::jsonb",
        ),
        (
            "text",
            "->>",
            "unknown",
            "only JSON is read so: t.a::jsonb. What ->> gave is text: write -> for each step but \
             the last",
        ),
        (
            "timestamp with time zone",
            "-",
            "integer",
            "a time is moved by an interval, as in - interval '7 days'",
        ),
        ("date", "+", "text", "cast it: $1::interval"),
        ("integer", "+", "text", "cast the text: $1::numeric"),
        ("text", "*", "text", "cast the text: t.a::numeric"),
        (
            "integer",
            "||",
            "integer",
            "|| joins text: t.a::text || $1::text",
        ),
        // No cast makes these the same.
        ("uuid", "=", "integer", ""),
        ("jsonb", "=", "json", ""),
        ("inet", "&&", "text", ""),
    ] {
        assert_eq!(
            told(left, symbol, right, &sides),
            want,
            "{left} {symbol} {right}"
        );
    }
    let sides = Sides {
        of_array: true,
        ..sides
    };
    assert_eq!(
        told("uuid", "=", "text", &sides),
        "cast one side: $1::uuid[], or t.a::text"
    );
    assert_eq!(told("text", "=", "bigint", &sides), "$1::text[]");
    let written_out = Sides {
        right: None,
        of_array: false,
        ..sides
    };
    assert_eq!(
        told("text", "=", "bigint", &written_out),
        "put the number in quotes, or cast the text: t.a::numeric"
    );
    let of_one = Sides {
        right: Some("$1".to_owned()),
        list: Some(List::OfOne),
        ..Sides::default()
    };
    assert_eq!(
        told("uuid", "=", "jsonb", &of_one),
        "an array in `params` is a list to = ANY ($1), not to IN ($1)"
    );
    assert_eq!(
        told("uuid", "=", "text", &of_one),
        "cast one side: $1::uuid, or (...)::text"
    );
    // Of any other the types are all there is to say.
    let listed = Sides {
        left: Some("a".to_owned()),
        list: Some(List::Other),
        ..Sides::default()
    };
    for right in ["jsonb", "text", "bigint"] {
        for left in ["uuid", "text", "json", "timestamp with time zone"] {
            assert_eq!(told(left, "<>", right, &listed), "", "{left} {right}");
        }
    }
    assert_eq!(
        told("uuid", "=", "text", &Sides::default()),
        "cast one side: (...)::uuid, or (...)::text"
    );
}

#[test]
fn a_cast_there_is_none_for_is_told_the_way_round() {
    let sides = Sides {
        left: Some("a".to_owned()),
        ..Sides::default()
    };
    for (from, to, want) in [
        (
            "jsonb",
            "uuid[]",
            "a JSON array is read element by element: \
             ARRAY(SELECT jsonb_array_elements_text(a)::uuid)",
        ),
        (
            "jsonb",
            "uuid",
            "take the value as text and cast that: (doc ->> 'key')::uuid",
        ),
        ("text[]", "jsonb", "make JSON of it: to_jsonb(a)"),
        (
            "timestamp with time zone",
            "integer",
            "take the seconds: extract(epoch FROM a)",
        ),
        ("bigint", "date", "read it as seconds: to_timestamp(a)"),
        (
            "app.mood[]",
            "crm.mood[]",
            "cast through text: a::text[]::crm.mood[]",
        ),
        (
            "app.mood",
            "crm.mood",
            "cast through text: a::text::crm.mood",
        ),
        ("integer", "uuid", ""),
        ("uuid", "integer", ""),
    ] {
        let given = Given::Cast {
            from: from.to_owned(),
            to: to.to_owned(),
        };
        let told = mended(&given, &sides);
        assert_eq!(told[0], format!("{from} has no cast to {to}"));
        assert_eq!(told[1..].join("; "), want, "{from} to {to}");
    }
}

#[test]
fn a_function_is_told_which_argument_to_cast() {
    let round = [
        "round(double precision)",
        "round(numeric)",
        "round(numeric,integer)",
    ];
    let trunc = [
        "date_trunc(text,interval)",
        "date_trunc(text,timestamp with time zone)",
        "date_trunc(text,timestamp without time zone)",
        "date_trunc(text,timestamp with time zone,text)",
    ];
    let min = ["min(anyarray)", "min(anyenum)", "min(bigint)", "min(text)"];
    for (given, signatures, want) in [
        (
            vec!["double precision", "integer"],
            &round[..],
            "cast argument 1 to numeric: a::numeric",
        ),
        (vec!["uuid"], &min, "cast argument 1 to text: a::text"),
        (
            vec!["uuid", "integer"],
            &["left(text,integer)"],
            "cast argument 1 to text: a::text",
        ),
        (
            vec!["json"],
            &["jsonb_array_elements(jsonb)"],
            "cast argument 1 to jsonb: a::jsonb",
        ),
        (
            vec!["unknown", "text"],
            &trunc,
            "cast argument 2 to timestamp with time zone: (...)::timestamp with time zone",
        ),
        (
            vec!["timestamp with time zone", "unknown"],
            &trunc,
            "swap the arguments: date_trunc(text,timestamp with time zone)",
        ),
        (
            vec!["integer", "unknown", "unknown"],
            &["replace(text,text,text)"],
            "cast argument 1 to text: a::text",
        ),
        // Nothing here is what was meant.
        (vec!["jsonb"], &["unnest(anyarray)", "unnest(tsvector)"], ""),
        (vec!["integer", "integer"], &["lower(text)"], ""),
    ] {
        let given: Vec<String> = given.into_iter().map(str::to_owned).collect();
        let told = call(&given, signatures, &[Some("a".to_owned()), None]);
        assert_eq!(told[0], format!("it was given ({})", given.join(", ")));
        assert_eq!(told[1..].join("; "), want, "{given:?}");
    }
}
