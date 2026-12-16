//! The only forms in which a caller's text may become part of an API path.
//! A URL has no bind parameters, so a name is checked against the rule
//! Kubernetes itself applies: nothing that passes can hold `/`, `%`, `?` or
//! be a `.` / `..` segment, so no name can leave the path it was put in.

const LABEL_MAX_BYTES: usize = 63;
const SUBDOMAIN_MAX_BYTES: usize = 253;

/// An RFC 1123 label: a namespace.
pub fn is_label(s: &str) -> bool {
    s.len() <= LABEL_MAX_BYTES && is_dns_part(s)
}

/// An RFC 1123 subdomain: most object names, and an API group.
pub fn is_subdomain(s: &str) -> bool {
    s.len() <= SUBDOMAIN_MAX_BYTES && s.split('.').all(is_dns_part)
}

/// Any object name: RBAC names also hold `:` and upper case
/// (`system:node:a`), which are inert in a path segment.
pub fn is_object_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= SUBDOMAIN_MAX_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b))
        && s.bytes().any(|b| b.is_ascii_alphanumeric())
}

/// A plural resource name (`pods`). Never `pods/log`: a subresource is its
/// own tool or none.
pub fn is_resource(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= LABEL_MAX_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// A Secret's data key.
pub fn is_data_key(s: &str) -> bool {
    !matches!(s, "" | "." | "..")
        && s.len() <= SUBDOMAIN_MAX_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

fn is_dns_part(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `apiVersion` split into its path: `v1` is the core group, anything else
/// `group/version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiVersion(String);

impl ApiVersion {
    pub fn parse(s: &str) -> Option<Self> {
        let valid = match s.split_once('/') {
            None => is_label(s),
            Some((group, version)) => is_subdomain(group) && is_label(version),
        };
        valid.then(|| Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `/api/v1` or `/apis/<group>/<version>`.
    pub fn path(&self) -> String {
        let root = if self.0.contains('/') { "apis" } else { "api" };
        format!("/{root}/{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Text that would change the request if it reached the path unchecked.
    const HOSTILE: [&str; 12] = [
        "",
        ".",
        "..",
        "a/b",
        "../kube-system",
        "a%2fb",
        "a?x=1",
        "a#b",
        "a b",
        "a\nb",
        "a\\b",
        "é",
    ];

    #[test]
    fn no_form_accepts_text_that_can_leave_its_path_segment() {
        for s in HOSTILE {
            assert!(!is_label(s), "{s:?}");
            assert!(!is_subdomain(s), "{s:?}");
            assert!(!is_object_name(s), "{s:?}");
            assert!(!is_resource(s), "{s:?}");
            assert!(!is_data_key(s), "{s:?}");
        }
        for s in ["*", "A", "-a", "a-", "a.b"] {
            assert!(!is_label(s), "{s:?}");
        }
        for s in ["", "..", "/v1", "apps/", "apps/v1/x", "../v1", "apps/../v1"] {
            assert_eq!(ApiVersion::parse(s), None, "{s:?}");
        }
    }

    #[test]
    fn real_names_pass() {
        assert!(is_label("web-1") && is_subdomain("app.kubernetes.io"));
        assert!(is_object_name("system:node:a") && is_object_name("web-7d9f.x"));
        assert!(is_resource("deployments") && is_data_key("tls.crt"));
        assert_eq!(ApiVersion::parse("v1").unwrap().path(), "/api/v1");
        assert_eq!(
            ApiVersion::parse("apps/v1").unwrap().path(),
            "/apis/apps/v1"
        );
    }
}
