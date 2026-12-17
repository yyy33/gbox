use anyhow::{Context, anyhow};
use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_FILENAME: &str = "gbox.toml";

/// 判断当前进程是否以 root 权限运行（Unix UID 0）。
pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid is always safe to call and has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// 判断当前宿主环境是否为 OpenWrt（依据标准只读特征文件）。
pub fn is_openwrt() -> bool {
    Path::new("/etc/openwrt_release").exists() || Path::new("/etc/openwrt_version").exists()
}

/// 返回本机固定默认配置目录：
/// - `root`（含 OpenWrt）：`/etc/gbox`
/// - 普通用户：`$XDG_CONFIG_HOME/gbox` 或 `$HOME/.config/gbox`
pub fn default_config_dir() -> anyhow::Result<PathBuf> {
    resolve_config_dir(
        is_root(),
        env::var_os("XDG_CONFIG_HOME"),
        env::var_os("HOME"),
    )
}

/// 返回本机固定默认配置文件路径（`<default_config_dir>/gbox.toml`）。
pub fn default_config_path() -> anyhow::Result<PathBuf> {
    Ok(default_config_dir()?.join(DEFAULT_CONFIG_FILENAME))
}

/// 返回本机统一缓存目录（用于订阅源、`.grs` 规则包与日志文件）：
/// - OpenWrt：`/tmp/gbox/cache`（防止反复擦写路由器闪存）
/// - Linux `root`：`/var/lib/gbox`
/// - 普通用户：`$XDG_CACHE_HOME/gbox` 或 `$HOME/.cache/gbox`
pub fn default_cache_dir() -> anyhow::Result<PathBuf> {
    resolve_cache_dir(
        is_openwrt(),
        is_root(),
        env::var_os("XDG_CACHE_HOME"),
        env::var_os("HOME"),
    )
}

/// 基于配置文件所在目录解析相对路径；若 `path` 已是绝对路径则保持不变。
pub fn resolve_relative_to(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

/// 将配置文件路径转为其所在基准目录（绝对路径，绝不依赖可执行文件所在目录）。
pub fn config_base_dir(conf_path: &Path) -> anyhow::Result<PathBuf> {
    let abs = if conf_path.is_absolute() {
        conf_path.to_path_buf()
    } else {
        env::current_dir()
            .context("无法获取当前工作目录以定位配置文件所在目录")?
            .join(conf_path)
    };
    let parent = abs
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("配置文件路径 {} 没有有效的父目录", abs.display()))?;
    Ok(parent.to_path_buf())
}

fn resolve_config_dir(
    root: bool,
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
) -> anyhow::Result<PathBuf> {
    if root {
        return Ok(PathBuf::from("/etc/gbox"));
    }
    if let Some(xdg) = non_empty_path(xdg_config_home)
        && xdg.is_absolute()
    {
        return Ok(xdg.join("gbox"));
    }
    if let Some(home_dir) = non_empty_path(home) {
        return Ok(home_dir.join(".config").join("gbox"));
    }
    Err(anyhow!(
        "无法确定默认配置目录（未设置 XDG_CONFIG_HOME 或 HOME），请通过 -c/--conf 或环境变量 GBOX_CONF 指定配置文件"
    ))
}

fn resolve_cache_dir(
    openwrt: bool,
    root: bool,
    xdg_cache_home: Option<OsString>,
    home: Option<OsString>,
) -> anyhow::Result<PathBuf> {
    if openwrt {
        return Ok(PathBuf::from("/tmp/gbox/cache"));
    }
    if root {
        return Ok(PathBuf::from("/var/lib/gbox"));
    }
    if let Some(xdg) = non_empty_path(xdg_cache_home)
        && xdg.is_absolute()
    {
        return Ok(xdg.join("gbox"));
    }
    if let Some(home_dir) = non_empty_path(home) {
        return Ok(home_dir.join(".cache").join("gbox"));
    }
    Err(anyhow!(
        "无法确定默认缓存目录（未设置 XDG_CACHE_HOME 或 HOME）"
    ))
}

fn non_empty_path(raw: Option<OsString>) -> Option<PathBuf> {
    let val = raw?;
    if val.is_empty() {
        None
    } else {
        Some(PathBuf::from(val))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_non_root_config_dirs_follow_spec() {
        assert_eq!(
            resolve_config_dir(true, Some("/tmp/xdg".into()), Some("/home/u".into())).unwrap(),
            PathBuf::from("/etc/gbox")
        );
        assert_eq!(
            resolve_config_dir(false, Some("/custom/cfg".into()), Some("/home/u".into())).unwrap(),
            PathBuf::from("/custom/cfg/gbox")
        );
        assert_eq!(
            resolve_config_dir(false, None, Some("/home/u".into())).unwrap(),
            PathBuf::from("/home/u/.config/gbox")
        );
        // 相对 XDG_CONFIG_HOME 按规范忽略并回退到 $HOME/.config/gbox
        assert_eq!(
            resolve_config_dir(false, Some("relative/cfg".into()), Some("/home/u".into())).unwrap(),
            PathBuf::from("/home/u/.config/gbox")
        );
        assert!(resolve_config_dir(false, None, None).is_err());
    }

    #[test]
    fn cache_dir_separates_openwrt_root_and_regular_user() {
        assert_eq!(
            resolve_cache_dir(true, true, None, Some("/root".into())).unwrap(),
            PathBuf::from("/tmp/gbox/cache")
        );
        assert_eq!(
            resolve_cache_dir(false, true, None, Some("/root".into())).unwrap(),
            PathBuf::from("/var/lib/gbox")
        );
        assert_eq!(
            resolve_cache_dir(
                false,
                false,
                Some("/tmp/xdg-cache".into()),
                Some("/home/u".into())
            )
            .unwrap(),
            PathBuf::from("/tmp/xdg-cache/gbox")
        );
        assert_eq!(
            resolve_cache_dir(false, false, None, Some("/home/u".into())).unwrap(),
            PathBuf::from("/home/u/.cache/gbox")
        );
    }

    #[test]
    fn relative_paths_anchor_to_config_directory() {
        let base = Path::new("/etc/gbox");
        assert_eq!(
            resolve_relative_to(base, Path::new("./node.key")),
            PathBuf::from("/etc/gbox/./node.key")
        );
        assert_eq!(
            resolve_relative_to(base, Path::new("/opt/keys/node.key")),
            PathBuf::from("/opt/keys/node.key")
        );
        assert_eq!(
            config_base_dir(Path::new("/tmp/lab/gbox.toml")).unwrap(),
            PathBuf::from("/tmp/lab")
        );
    }
}
