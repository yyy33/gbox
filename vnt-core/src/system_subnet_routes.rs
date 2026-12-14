#![cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]

use crate::nat::NetInput;
use ipnet::Ipv6Net;
#[cfg(any(not(target_os = "linux"), feature = "route-manager"))]
use route_manager::{Route, RouteManager};
use std::net::{IpAddr, Ipv4Addr};

#[cfg(all(target_os = "linux", not(feature = "route-manager")))]
mod ip_command;
#[cfg(all(target_os = "linux", not(feature = "route-manager")))]
use ip_command::{Route, SystemRouteBackend};

/// Own only routes actually added by VNT; connected/system routes are left untouched.
pub(crate) struct VirtualIpv6Routes<B: RouteBackend = SystemRouteBackend> {
    backend: B,
    installed: Vec<(Ipv6Net, Route)>,
    if_index: u32,
}

impl VirtualIpv6Routes<SystemRouteBackend> {
    pub(crate) fn new(if_index: u32) -> std::io::Result<Self> {
        Ok(Self {
            backend: SystemRouteBackend::new()?,
            installed: vec![],
            if_index,
        })
    }
}

impl<B: RouteBackend> VirtualIpv6Routes<B> {
    pub(crate) fn reconcile(&mut self, ula_prefixes: &[Ipv6Net]) -> std::io::Result<()> {
        let mut desired: Vec<Ipv6Net> = ula_prefixes.to_vec();
        let ff00: Ipv6Net = "ff00::/8".parse().expect("valid multicast prefix");
        if !desired.contains(&ff00) {
            desired.push(ff00);
        }

        let mut remaining = Vec::with_capacity(self.installed.len());
        for (prefix, route) in std::mem::take(&mut self.installed) {
            if desired.contains(&prefix) {
                remaining.push((prefix, route));
            } else if let Err(error) = self.backend.delete(&route) {
                log::warn!("delete stale ipv6 route [{route}] error: {error:?}");
                remaining.push((prefix, route));
            }
        }
        self.installed = remaining;

        for prefix in desired {
            if self.installed.iter().any(|(p, _)| *p == prefix) {
                continue;
            }
            let route = Route::new(prefix.network().into(), prefix.prefix_len())
                .with_if_index(self.if_index);
            if self.backend.contains(&route)? {
                continue;
            }
            match self.backend.add(&route) {
                Ok(()) => self.installed.push((prefix, route)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

impl<B: RouteBackend> Drop for VirtualIpv6Routes<B> {
    fn drop(&mut self) {
        for (_, route) in &self.installed {
            let _ = self.backend.delete(route);
        }
    }
}

pub(crate) fn prepare(if_index: u32) -> std::io::Result<SystemRouteReconciler> {
    Ok(SystemRouteReconciler {
        inner: RouteReconciler::new(if_index)?,
    })
}

pub(crate) struct SystemRouteReconciler {
    inner: RouteReconciler<SystemRouteBackend>,
}

impl SystemRouteReconciler {
    #[allow(dead_code)]
    pub(crate) fn apply(&mut self, desired: Vec<NetInput>) {
        let entries = desired
            .into_iter()
            .map(|input| SystemRouteSpec {
                input,
                pref_src: None,
            })
            .collect();
        self.inner.reconcile(entries)
    }

    pub(crate) fn apply_with_pref_src(&mut self, desired: Vec<(NetInput, Option<Ipv4Addr>)>) {
        let entries = desired
            .into_iter()
            .map(|(input, pref_src)| SystemRouteSpec { input, pref_src })
            .collect();
        self.inner.reconcile(entries)
    }
}

pub(crate) trait RouteBackend {
    fn add(&mut self, route: &Route) -> std::io::Result<()>;
    fn delete(&mut self, route: &Route) -> std::io::Result<()>;
    fn contains(&mut self, route: &Route) -> std::io::Result<bool>;
}

#[cfg(any(not(target_os = "linux"), feature = "route-manager"))]
pub(crate) struct SystemRouteBackend(RouteManager);

#[cfg(any(not(target_os = "linux"), feature = "route-manager"))]
impl SystemRouteBackend {
    fn new() -> std::io::Result<Self> {
        Ok(Self(RouteManager::new()?))
    }
}

#[cfg(any(not(target_os = "linux"), feature = "route-manager"))]
impl RouteBackend for SystemRouteBackend {
    fn contains(&mut self, route: &Route) -> std::io::Result<bool> {
        Ok(self.0.list()?.iter().any(|existing| {
            existing.destination() == route.destination()
                && existing.prefix() == route.prefix()
                && existing.if_index() == route.if_index()
        }))
    }
    fn add(&mut self, route: &Route) -> std::io::Result<()> {
        self.0.add(route)
    }

    fn delete(&mut self, route: &Route) -> std::io::Result<()> {
        self.0.delete(route)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SystemRouteSpec {
    input: NetInput,
    pref_src: Option<Ipv4Addr>,
}

struct RouteReconciler<B: RouteBackend> {
    backend: B,
    if_index: u32,
    installed: Vec<SystemRouteSpec>,
}

impl RouteReconciler<SystemRouteBackend> {
    fn new(if_index: u32) -> std::io::Result<Self> {
        Ok(Self {
            backend: SystemRouteBackend::new()?,
            if_index,
            installed: Vec::new(),
        })
    }
}

impl<B: RouteBackend> RouteReconciler<B> {
    fn route(&self, spec: &SystemRouteSpec) -> Route {
        let route = Route::new(spec.input.net.network().into(), spec.input.net.prefix_len())
            .with_gateway(spec.input.target_ip.into())
            .with_if_index(self.if_index);
        if let Some(pref_src) = spec.pref_src {
            #[cfg(any(
                target_os = "linux",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            return route.with_pref_source(IpAddr::V4(pref_src));
        }
        route
    }

    /// 单条路由失败（如同前缀路由已产生的 EEXIST）只告警跳过：路由冲突
    /// 不应让组网启动失败。失败条目不记入 installed，后续 reconcile 会重试；
    /// 删除失败的条目保留在 installed 中，供重试与 Drop 清理。
    fn reconcile(&mut self, desired: Vec<SystemRouteSpec>) {
        let stale = self
            .installed
            .iter()
            .filter(|spec| !desired.contains(spec))
            .cloned()
            .collect::<Vec<_>>();
        for spec in stale {
            let route = self.route(&spec);
            match self.backend.delete(&route) {
                Ok(()) => {
                    self.installed.retain(|installed| installed != &spec);
                    log::info!("delete route [{route}] successful");
                }
                Err(error) => log::warn!("delete route [{route}] error: {error:?}"),
            }
        }

        for spec in desired {
            if self.installed.contains(&spec) {
                continue;
            }
            let route = self.route(&spec);
            match self.backend.add(&route) {
                Ok(()) => {
                    self.installed.push(spec);
                    log::info!("add route [{route}] successful");
                }
                Err(error) => log::warn!("add route [{route}] error: {error:?}"),
            }
        }
    }
}

impl<B: RouteBackend> Drop for RouteReconciler<B> {
    fn drop(&mut self) {
        let installed = std::mem::take(&mut self.installed);
        for spec in installed {
            let route = self.route(&spec);
            if let Err(error) = self.backend.delete(&route) {
                log::warn!("cleanup route [{route}] error: {error:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::Ipv4Net;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    struct Ipv6Backend {
        routes: Arc<Mutex<Vec<Route>>>,
        fail_next_add: bool,
    }
    impl RouteBackend for Ipv6Backend {
        fn contains(&mut self, route: &Route) -> std::io::Result<bool> {
            Ok(self.routes.lock().unwrap().contains(route))
        }
        fn add(&mut self, route: &Route) -> std::io::Result<()> {
            if std::mem::take(&mut self.fail_next_add) {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            self.routes.lock().unwrap().push(route.clone());
            Ok(())
        }
        fn delete(&mut self, route: &Route) -> std::io::Result<()> {
            self.routes.lock().unwrap().retain(|v| v != route);
            Ok(())
        }
    }

    #[test]
    fn ipv6_routes_are_idempotent_retry_errors_and_preserve_system_routes() {
        let ula: Ipv6Net = "fd11:2233:4455:1::/64".parse().unwrap();
        let connected = Route::new(ula.network().into(), ula.prefix_len()).with_if_index(7);
        let routes = Arc::new(Mutex::new(vec![connected.clone()]));
        {
            let mut reconciler = VirtualIpv6Routes {
                backend: Ipv6Backend {
                    routes: routes.clone(),
                    fail_next_add: true,
                },
                installed: vec![],
                if_index: 7,
            };
            assert!(reconciler.reconcile(&[ula]).is_err());
            assert!(reconciler.installed.is_empty());
            reconciler.reconcile(&[ula]).unwrap();
            reconciler.reconcile(&[ula]).unwrap();
            assert_eq!(reconciler.installed.len(), 1);
            assert_eq!(routes.lock().unwrap().len(), 2);
        }
        assert_eq!(*routes.lock().unwrap(), vec![connected]);
    }

    #[derive(Default)]
    struct MockBackend {
        events: Arc<Mutex<Vec<String>>>,
        fail_next_add: bool,
    }

    impl RouteBackend for MockBackend {
        fn contains(&mut self, _route: &Route) -> std::io::Result<bool> {
            Ok(false)
        }

        fn add(&mut self, route: &Route) -> std::io::Result<()> {
            self.events.lock().unwrap().push(format!("add {route}"));
            if std::mem::take(&mut self.fail_next_add) {
                Err(std::io::Error::other("simulated add failure"))
            } else {
                Ok(())
            }
        }

        fn delete(&mut self, route: &Route) -> std::io::Result<()> {
            self.events.lock().unwrap().push(format!("delete {route}"));
            Ok(())
        }
    }

    fn spec(net: &str, target: [u8; 4], pref_src: Option<[u8; 4]>) -> SystemRouteSpec {
        SystemRouteSpec {
            input: NetInput {
                net: net.parse::<Ipv4Net>().unwrap(),
                target_ip: Ipv4Addr::from(target),
            },
            pref_src: pref_src.map(Ipv4Addr::from),
        }
    }

    #[test]
    fn failed_add_is_retried_and_snapshot_replacement_deletes_stale_route() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let backend = MockBackend {
            events: events.clone(),
            fail_next_add: true,
        };
        let mut reconciler = RouteReconciler {
            backend,
            if_index: 7,
            installed: Vec::new(),
        };
        let old = spec("192.168.0.0/24", [100, 64, 1, 2], Some([100, 64, 1, 1]));
        let new = spec("172.16.0.0/16", [100, 64, 2, 3], Some([100, 64, 2, 1]));

        reconciler.reconcile(vec![old.clone()]);
        assert!(reconciler.installed.is_empty());
        reconciler.reconcile(vec![old.clone()]);
        assert_eq!(reconciler.installed, vec![old]);
        reconciler.reconcile(vec![new.clone()]);
        assert_eq!(reconciler.installed, vec![new]);

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 4);
        assert!(events[0].starts_with("add "));
        assert!(events[1].starts_with("add "));
        assert!(events[2].starts_with("delete "));
        assert!(events[3].starts_with("add "));
    }

    /// 单条路由添加失败（如内核已存在同前缀路由产生的 EEXIST）不能中断
    /// 其余路由的安装，也不能让调用方拿到错误
    #[test]
    fn failed_add_does_not_block_remaining_routes() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let backend = MockBackend {
            events: events.clone(),
            fail_next_add: true,
        };
        let mut reconciler = RouteReconciler {
            backend,
            if_index: 7,
            installed: Vec::new(),
        };
        let first = spec("192.168.0.0/24", [100, 64, 1, 2], Some([100, 64, 1, 1]));
        let second = spec("172.16.0.0/16", [100, 64, 1, 3], Some([100, 64, 1, 1]));

        reconciler.reconcile(vec![first.clone(), second.clone()]);
        assert_eq!(reconciler.installed, vec![second.clone()]);

        // 失败条目在下一次 reconcile 重试成功
        reconciler.reconcile(vec![first.clone(), second.clone()]);
        assert_eq!(reconciler.installed, vec![second, first]);

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 3);
    }

    #[test]
    fn drop_cleans_installed_routes() {
        let events = Arc::new(Mutex::new(Vec::new()));
        {
            let mut reconciler = RouteReconciler {
                backend: MockBackend {
                    events: events.clone(),
                    fail_next_add: false,
                },
                if_index: 9,
                installed: Vec::new(),
            };
            reconciler.reconcile(vec![spec(
                "192.168.1.0/24",
                [100, 64, 1, 2],
                Some([100, 64, 1, 1]),
            )]);
        }
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events[0].starts_with("add "));
        assert!(events[1].starts_with("delete "));
    }
}
