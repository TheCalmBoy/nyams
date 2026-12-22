fn main() {
    let cfg = nyams_compose::Config {
        seerr: true,
        watchtower: true,
        ..Default::default()
    };
    let r = nyams_compose::render(&cfg).unwrap();
    print!("{}", r.compose_yaml);
    eprintln!("warnings={:?} services={:?}", r.warnings, r.desired.services);
}
