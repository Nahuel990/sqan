fn main() {
    let args: Vec<Vec<u8>> = std::env::args_os()
        .skip(1)
        .map(|a| sqan::fsx::os_bytes(&a))
        .collect();
    std::process::exit(sqan::cli::run(args));
}
