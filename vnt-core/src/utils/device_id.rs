use anyhow::Context;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

static DEVICE_ID_DIR: OnceLock<PathBuf> = OnceLock::new();

/// 由宿主（例如 Android JNI 的 DE 配置目录）在启动阶段注入持久化设备 ID 所在目录。
pub fn set_device_id_dir(dir: PathBuf) {
    let _ = DEVICE_ID_DIR.set(dir);
}

pub fn get_device_id() -> anyhow::Result<String> {
    #[cfg(not(target_os = "android"))]
    match machine_uid::get() {
        Ok(id) => return Ok(id),
        Err(e) => {
            log::warn!("Failed to get system ID: {}. Using fallback.", e);
        }
    }

    get_fallback_id()
}

/// fallback 设备 ID 文件路径：优先使用宿主注入的持久化目录（Android DE 配置目录），
/// 否则锚定固定配置目录（root `/etc/gbox/device_id`，普通用户 `$XDG_CONFIG_HOME/gbox/device_id` 或 `~/.config/gbox/device_id`），
/// 彻底废除 `current_exe()` 同级目录写入；若环境变量缺失则回退至系统临时目录。
fn fallback_id_path() -> PathBuf {
    if let Some(dir) = DEVICE_ID_DIR.get() {
        return dir.join("device_id");
    }
    #[cfg(not(target_os = "android"))]
    if let Ok(dir) = crate::utils::paths::default_config_dir() {
        return dir.join("device_id");
    }
    std::env::temp_dir().join("gbox_device_id")
}

fn get_fallback_id() -> anyhow::Result<String> {
    let path = fallback_id_path();

    if let Ok(content) = fs::read_to_string(&path) {
        let id = content.trim();
        if !id.is_empty() {
            return Ok(id.to_string());
        }
    }

    let new_id = uuid::Uuid::new_v4().to_string();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).context("Failed to create device_id parent directory")?;
    }
    fs::write(&path, &new_id).context("Failed to write device_id file")?;

    Ok(new_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 路径必须为绝对路径且不再指向可执行文件所在目录
    #[test]
    fn test_fallback_id_path_is_absolute() {
        let path = fallback_id_path();
        assert!(path.is_absolute(), "path should be absolute: {path:?}");
        assert_eq!(path.file_name().unwrap(), "device_id");
    }
}
