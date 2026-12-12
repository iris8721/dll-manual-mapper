use std::path::PathBuf;
use wraith::{pe, TargetProcess};

fn main() {
    let mut arguments = std::env::args().skip(1);
    let pid = arguments
        .next()
        .and_then(|value| value.parse().ok())
        .expect("usage: map_test_dll <pid> <dll-path>");
    let path = arguments
        .next()
        .map(PathBuf::from)
        .expect("usage: map_test_dll <pid> <dll-path>");
    let image = std::fs::read(&path).expect("failed to read DLL");
    let marker = pe::export_rva(&image, "marker_addr").expect("marker_addr export not found");

    let target = TargetProcess::attach_pid(pid).expect("failed to attach");
    let base = target.map_module(&image).expect("failed to map DLL");
    let marker_address = target
        .call_remote(base + u64::from(marker), 0, 0, 0)
        .expect("failed to call marker_addr");
    let mut marker_bytes = [0; 8];
    target
        .read_memory(marker_address, &mut marker_bytes)
        .expect("failed to read marker");
    let value = u64::from_le_bytes(marker_bytes);

    if value != 0xdead_beef_cafe_f00d {
        panic!("unexpected marker value {value:#x}");
    }
    println!("mapped {path:?} at {base:#x}");
}
