//! Page access layers on top of existing operation permissions and site scope.
use crate::models::UserPermissions;

pub const PAGES: &[&str] = &[
    "dashboard",
    "devices",
    "sensors",
    "map",
    "logs",
    "alerts",
    "reports",
    "boards",
    "discovery",
    "interfaces",
    "flows_events",
    "assurance",
    "wireless",
    "inventory_ext",
    "settings",
    "users",
    "integrations",
    "ha_cluster",
    "system_health",
    "enterprise_admin",
];

pub fn valid(permissions: &UserPermissions) -> bool {
    permissions.pages.as_ref().is_none_or(|pages| {
        pages.len() <= PAGES.len() && pages.iter().all(|p| PAGES.contains(&p.as_str()))
    })
}

pub fn allows(permissions: &UserPermissions, page: &str) -> bool {
    permissions
        .pages
        .as_ref()
        .is_none_or(|pages| pages.iter().any(|p| p == page))
}

pub fn authorizes(permissions: &UserPermissions, path: &str, read: bool) -> bool {
    if permissions.pages.is_none() {
        return true;
    }

    let under = |prefix: &str| {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    // Identity-provider settings can grant unrestricted accounts via login.
    if !read && under("/api/sso/oidc/providers") {
        return false;
    }
    let pages: &[&str] = match path {
        "/api/session" | "/api/user/change-password" => return true,
        "/devices" if read => &[
            "dashboard",
            "devices",
            "sensors",
            "map",
            "logs",
            "alerts",
            "reports",
            "boards",
            "discovery",
            "interfaces",
            "flows_events",
            "assurance",
            "wireless",
            "inventory_ext",
        ],
        p if p == "/devices" || under("/devices") => {
            if p.ends_with("/sensors") || p.contains("/sensors/") {
                &["devices", "sensors"]
            } else {
                &["devices"]
            }
        }
        "/api/host-traffic" => &["dashboard"],
        "/system_info" => &["system_health"],
        "/detect_subnet" | "/scan_network" | "/scan_network/cancel" => &["discovery"],
        "/logs" | "/logs_json" | "/export_log" => &["logs"],
        "/api/system-logs" => &["logs"],
        "/api/notifications" => &[
            "dashboard",
            "devices",
            "sensors",
            "alerts",
            "assurance",
            "logs",
        ],
        _ if under("/api/notifications") => &[
            "dashboard",
            "devices",
            "sensors",
            "alerts",
            "assurance",
            "logs",
        ],
        "/api/groups" if read => &[
            "devices",
            "sensors",
            "map",
            "alerts",
            "reports",
            "discovery",
            "ha_cluster",
            "boards",
        ],
        _ if under("/api/groups") => &["devices"],
        "/api/templates" if read => &["devices", "discovery", "sensors"],
        _ if under("/api/templates") => &["devices"],
        "/api/probes" if read => &[
            "ha_cluster",
            "devices",
            "discovery",
            "dashboard",
            "integrations",
            "assurance",
        ],
        _ if under("/api/probes") || under("/api/cluster") => &["ha_cluster"],
        "/api/analytics/baselines" => &["dashboard", "devices", "reports"],
        "/api/analytics/traffic-volume" => &[
            "dashboard",
            "devices",
            "alerts",
            "reports",
            "boards",
            "interfaces",
        ],
        _ if under("/api/analytics/device-history") || under("/api/analytics/device-coverage") => {
            &["devices", "alerts", "reports", "boards"]
        }
        "/api/alert-rules" if read => &["dashboard", "devices", "alerts"],
        _ if under("/api/alert-rules") => &["alerts"],
        "/api/dashboards" if read => &["dashboard", "devices", "boards"],
        _ if under("/api/dashboards") || under("/dashboard") => &["boards"],
        _ if under("/api/sensors") => {
            if read {
                &["sensors", "devices"]
            } else {
                &["sensors"]
            }
        }
        _ if under("/api/discovery") => &["discovery"],
        "/api/dependencies/graph" | "/api/topology/lldp-links" => {
            &["map", "interfaces", "assurance"]
        }
        _ if under("/api/interfaces") || under("/api/devices") => &["interfaces"],
        _ if under("/api/flows") || under("/api/events") => &["flows_events"],
        _ if under("/api/service-paths") || under("/api/sla") || under("/api/maintenance") => {
            &["assurance"]
        }
        "/api/tickets" if read => &["assurance", "dashboard", "logs"],
        _ if under("/api/tickets") => &["assurance", "logs"],
        _ if under("/api/wireless") => &["wireless"],
        _ if under("/api/ipam")
            || under("/api/configs")
            || under("/api/endpoints")
            || under("/api/switch-ports") =>
        {
            &["inventory_ext"]
        }
        p if p == "/api/report"
            || under("/api/generated-reports")
            || under("/api/report-templates")
            || under("/api/report-schedules") =>
        {
            &["reports"]
        }
        p if under("/api/email") || p == "/api/settings/integrations" => &["integrations"],
        "/api/settings" => &["settings", "integrations"],
        "/api/operations/incidents" if read => &["assurance", "dashboard"],
        "/api/operations/deliveries" if read => &["alerts", "ha_cluster"],
        _ if under("/api/operations/deliveries") => &["alerts"],
        "/api/system/monitoring-health" | "/api/system/scheduler-health" => &["ha_cluster", "enterprise_admin"],
        "/api/system/reboot" => &["settings"],
        _ if under("/api/status-pages") => &["settings"],
        p if under("/api/users") => {
            if p.ends_with("/sites") || (p == "/api/users" && read) {
                &["users", "enterprise_admin"]
            } else {
                &["users"]
            }
        }
        _ if under("/api/service-identities")
            || under("/api/audit-logs")
            || under("/api/system")
            || under("/api/sso/oidc/providers") =>
        {
            &["enterprise_admin"]
        }
        _ => return false,
    };
    pages.iter().any(|page| allows(permissions, page))
}

/// A manager with custom access can delegate only rights and pages they hold.
pub fn can_delegate(actor: &UserPermissions, target: &UserPermissions) -> bool {
    let Some(actor_pages) = &actor.pages else {
        return true;
    };
    target
        .pages
        .as_ref()
        .is_some_and(|pages| pages.iter().all(|p| actor_pages.contains(p)))
        && (!target.can_manage_alerts() || actor.can_manage_alerts())
        && (!target.manage_users || actor.manage_users)
        && (!target.manage_settings || actor.manage_settings)
        && (!target.manage_devices || actor.manage_devices)
        && (!target.view_logs || actor.view_logs)
}
