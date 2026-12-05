fn main() {
    println!("cargo:rerun-if-changed=../../web");
    println!("cargo:rerun-if-changed=../../skills/berth-deploy/SKILL.md");
}
