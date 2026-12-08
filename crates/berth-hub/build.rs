fn main() {
    println!("cargo:rerun-if-changed=../../web");
    println!("cargo:rerun-if-changed=../../skills/berth-deploy/SKILL.md");
    println!("cargo:rerun-if-changed=../../skills/berth-deploy/references/lifecycle.md");
    println!("cargo:rerun-if-changed=../../skills/berth-deploy/references/runtime-and-api.md");
}
