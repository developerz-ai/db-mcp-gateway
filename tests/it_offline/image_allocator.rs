//! `ANSWER_MEMORY_MIB` bounds the process only while glibc gives large freed
//! buffers back and keeps few heaps of small ones (spec 03 §Resource safety).
//! Two lines of the image see to that.

const DOCKERFILE: &str = include_str!("../../Dockerfile");
const SPEC: &str = include_str!("../../website/docs/initial-idea/03-mcp-tools.md");
const QUICKSTART: &str = include_str!("../../website/docs/deployment/quickstart.md");

#[test]
fn the_image_sets_up_glibc_as_documented() {
    let (_, runtime) = DOCKERFILE.rsplit_once("\nFROM ").expect("a runtime stage");
    for name in ["MALLOC_MMAP_THRESHOLD_=", "MALLOC_ARENA_MAX="] {
        let setting = runtime
            .lines()
            .filter_map(|line| line.strip_prefix("ENV "))
            .find(|env| env.starts_with(name))
            .unwrap_or_else(|| panic!("ANSWER_MEMORY_MIB needs {name} in the runtime stage"));
        for (page, text) in [("spec 03", SPEC), ("quickstart", QUICKSTART)] {
            assert!(text.contains(setting), "{page} does not say {setting}");
        }
    }
}
