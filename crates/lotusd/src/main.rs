#![forbid(unsafe_code)]

fn main() {
    let config = match lotusd::Config::from_args() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };

    if let Err(error) = lotusd::harden::apply() {
        eprintln!("lotusd: {error}");
        std::process::exit(1);
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("lotusd: could not start runtime: {error}");
            std::process::exit(1);
        }
    };

    if let Err(error) = runtime.block_on(lotusd::run(config)) {
        eprintln!("lotusd: {error}");
        std::process::exit(1);
    }
}
