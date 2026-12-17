use std::io::Write;
use vnt_core::context::config::LogLevel;

fn to_log_filter(level: LogLevel) -> log::LevelFilter {
    match level {
        LogLevel::Trace => log::LevelFilter::Trace,
        LogLevel::Debug => log::LevelFilter::Debug,
        LogLevel::Info => log::LevelFilter::Info,
        LogLevel::Warn => log::LevelFilter::Warn,
        LogLevel::Error => log::LevelFilter::Error,
    }
}

pub fn log_init(log_name: &str, level: LogLevel) {
    log_init0(log_name, level, None);
}

#[cfg(all(feature = "rolling-logs", not(feature = "mini")))]
pub fn log_init0(log_name: &str, level: LogLevel, yaml: Option<&str>) {
    let Ok(cache_dir) = vnt_core::utils::paths::default_cache_dir() else {
        stderr_logger_init(level);
        return;
    };
    let path = cache_dir.join("logs");

    if std::fs::create_dir_all(&path).is_err() {
        stderr_logger_init(level);
        return;
    }

    let log_config = path.join(yaml.unwrap_or("log4rs.yaml"));
    if !log_config.exists()
        && let Ok(mut f) = std::fs::File::create(&log_config)
    {
        let log_file = path.join(format!("{log_name}.log"));
        let log_file_pattern = path.join(format!("{log_name}.{{}}.log"));
        let c = format!(
            r#"
refresh_rate: 30 seconds
appenders:
  rolling_file:
    kind: rolling_file
    path: {}
    append: true
    encoder:
      pattern: "{{d}} [{{f}}:{{L}}] {{h({{l}})}} {{M}}:{{m}}{{n}}"
    policy:
      kind: compound
      trigger:
        kind: size
        limit: 128 kb
      roller:
        kind: fixed_window
        pattern: {}
        base: 1
        count: 2
  console:
    kind: console
    encoder:
      pattern: "{{d}} {{h({{l}})}} {{m}}{{n}}"
root:
  level: {}
  appenders:
    - rolling_file
    - console
"#,
            log_file.display(),
            log_file_pattern.display(),
            level
        );
        let _ = f.write_all(c.as_bytes());
    }

    if log4rs::init_file(log_config, Default::default()).is_err() {
        stderr_logger_init(level);
    } else {
        log::set_max_level(to_log_filter(level));
    }
}

#[cfg(any(feature = "mini", not(feature = "rolling-logs")))]
pub fn log_init0(_log_name: &str, level: LogLevel, _yaml: Option<&str>) {
    stderr_logger_init(level);
}

fn stderr_logger_init(level: LogLevel) {
    struct ConsoleLogger;

    impl log::Log for ConsoleLogger {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.level() <= log::max_level()
        }

        fn log(&self, record: &log::Record<'_>) {
            if self.enabled(record.metadata()) {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "{} {}",
                    record.level(),
                    record.args()
                );
            }
        }

        fn flush(&self) {}
    }

    let filter = to_log_filter(level);
    if log::set_logger(&ConsoleLogger).is_ok() {
        log::set_max_level(filter);
    }
}
