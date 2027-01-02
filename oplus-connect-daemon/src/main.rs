#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(unix)]
use oplus_connect_daemon::ipc::{
    event_hub::EventHub, runtime::RuntimeDir, uds_http::UdsHttpServer,
};
use oplus_connect_daemon::{clipboard::ClipboardSync, discovery, probe, state::AppState};
use std::sync::Arc;
use tokio::{net::TcpListener, sync::Notify, task::JoinSet};
use tracing::info;
use tracing_subscriber::FmtSubscriber;

type Error = Box<dyn std::error::Error + Send + Sync>;

fn print_help() {
    println!(
        "oplus-connect-daemon {}\n\
         Usage:\n\
         \toplus-connect-daemon                                  Run background daemon & tray\n\
         \toplus-connect-daemon --onboard-adb [serial] [oppo_id] Onboard USB phone to native-tcp 45555\n\
         \toplus-connect-daemon --version                        Show version\n\
         \toplus-connect-daemon --help                           Show this help",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--help" | "-h") => {
            #[cfg(windows)]
            oplus_connect_daemon::win_runtime::attach_parent_console_if_available();
            print_help();
            return Ok(());
        }
        Some("--version" | "-V") => {
            #[cfg(windows)]
            oplus_connect_daemon::win_runtime::attach_parent_console_if_available();
            println!("oplus-connect-daemon {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--onboard-adb") => {
            #[cfg(windows)]
            oplus_connect_daemon::win_runtime::attach_parent_console_if_available();
            let subscriber = FmtSubscriber::builder()
                .with_max_level(oplus_connect_daemon::log_level_from_env())
                .with_target(false)
                .with_ansi(false)
                .with_writer(std::io::stderr)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            let usb = args.get(2).map(String::as_str);
            let oppo_id = args.get(3).map(String::as_str);
            match oplus_connect_daemon::adb_bridge::onboard_usb_device(usb, oppo_id) {
                Ok(dev) => {
                    println!("{}", serde_json::to_string_pretty(&dev)?);
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            }
        }
        _ => {}
    }

    #[cfg(windows)]
    let (_instance_guard, adb_keepalive_secs) = {
        let Some(guard) = oplus_connect_daemon::win_runtime::acquire_single_instance() else {
            return Ok(());
        };
        let win_cfg = oplus_connect_daemon::win_runtime::load_or_init_config();
        // SAFETY: still single-threaded before Tokio runtime creation.
        unsafe {
            oplus_connect_daemon::win_runtime::apply_config_defaults_single_threaded(&win_cfg);
        }
        match oplus_connect_daemon::win_runtime::make_file_log_writer() {
            Ok(writer) => {
                let subscriber = FmtSubscriber::builder()
                    .with_max_level(oplus_connect_daemon::log_level_from_env())
                    .with_target(false)
                    .with_ansi(false)
                    .with_writer(writer)
                    .finish();
                tracing::subscriber::set_global_default(subscriber)?;
            }
            Err(_) => {
                let subscriber = FmtSubscriber::builder()
                    .with_max_level(oplus_connect_daemon::log_level_from_env())
                    .with_target(false)
                    .with_ansi(false)
                    .with_writer(std::io::stderr)
                    .finish();
                tracing::subscriber::set_global_default(subscriber)?;
            }
        }
        (guard, win_cfg.effective_adb_keepalive_secs())
    };

    #[cfg(not(windows))]
    let adb_keepalive_secs = {
        let subscriber = FmtSubscriber::builder()
            .with_max_level(oplus_connect_daemon::log_level_from_env())
            .with_target(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber)?;
        30u64
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_daemon(adb_keepalive_secs))
}

async fn run_daemon(adb_keepalive_secs: u64) -> Result<(), Error> {
    let state = AppState::new();
    let reconnect_notify = Arc::new(Notify::new());
    #[cfg(windows)]
    {
        oplus_connect_daemon::win_tray::spawn_tray(state.clone(), reconnect_notify.clone());
        oplus_connect_daemon::win_media_toast::spawn_phone_media_watcher(state.clone());
        oplus_connect_daemon::win_media_toast::spawn_phone_otp_watcher(state.clone());
    }
    #[cfg(unix)]
    let directory = RuntimeDir::new()?;
    #[cfg(unix)]
    let event_hub = EventHub::bind(state.clone(), &directory)?;
    #[cfg(unix)]
    let uds_server = UdsHttpServer::bind(state.clone(), &directory, "oplus-dsp-ipc")?;
    #[cfg(unix)]
    let rc_server = UdsHttpServer::bind(state.clone(), &directory, "dsprc-ipc")?;

    let mut control = Vec::new();
    let mut data = Vec::new();
    // OPLUS_NO_PROBE=1 leaves control/data ports to an external daemon.
    if std::env::var("OPLUS_NO_PROBE").as_deref() != Ok("1") {
        probe::initialize_ksc()?;
        for port in [10150u16, 10152, 10155] {
            match TcpListener::bind(("0.0.0.0", port)).await {
                Ok(l) => control.push(l),
                Err(e) => {
                    tracing::error!("Failed to bind control TCP port {port}: {e}");
                    #[cfg(windows)]
                    oplus_connect_daemon::win_tray::show_port_conflict_error(port, &e);
                    return Err(e.into());
                }
            }
        }
        for port in [46888u16, 46999, 47888, 47999, 48999, 48888] {
            match TcpListener::bind(("0.0.0.0", port)).await {
                Ok(l) => data.push(l),
                Err(e) => {
                    tracing::error!("Failed to bind data TCP port {port}: {e}");
                    #[cfg(windows)]
                    oplus_connect_daemon::win_tray::show_port_conflict_error(port, &e);
                    return Err(e.into());
                }
            }
        }
    }
    let announcer = discovery::Announcer::new(10150)?;
    let mut servers = JoinSet::<Result<(), Error>>::new();
    #[cfg(unix)]
    {
        servers.spawn(event_hub.run());
        servers.spawn(uds_server.run());
        servers.spawn(rc_server.run());
        info!("IPC runtime directory: {}", directory.path().display());
    }
    for listener in control {
        let state = state.clone();
        servers.spawn(async move {
            probe::serve_port_probe(listener, state).await;
            Ok(())
        });
    }
    for listener in data {
        let state = state.clone();
        servers.spawn(async move {
            probe::serve_data_listener_with_state(listener, state).await;
            Ok(())
        });
    }
    let peer_state = state.clone();
    let announcer = announcer.spawn_with_state(state.clone(), move || {
        peer_state
            .devices
            .try_read()
            .ok()
            .and_then(|devices| {
                devices
                    .values()
                    .filter_map(|device| device.ip_address.as_deref())
                    .find_map(|ip| ip.parse().ok())
            })
            .or_else(|| {
                oplus_connect_daemon::net_utils::last_lan_peer(std::time::Duration::from_secs(86400))
            })
            .or_else(|| {
                oplus_connect_daemon::adb_bridge::known_peer_ips()
                    .into_iter()
                    .next()
            })
    });
    let reconnect_state = state.clone();
    let manual_reconnect = reconnect_notify.clone();
    servers.spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_cloud_poll: Option<std::time::Instant> = None;
        let mut last_local_ip: Option<String> =
            oplus_connect_daemon::net_utils::local_ip_for(Some("114.114.114.114"));
        let mut last_reverse_attempt: std::collections::HashMap<std::net::Ipv4Addr, std::time::Instant> =
            std::collections::HashMap::new();
        // Let listeners and SDP announcer start first.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        loop {
            let is_manual = tokio::select! {
                _ = tick.tick() => false,
                _ = manual_reconnect.notified() => true,
            };
            let current_local_ip =
                oplus_connect_daemon::net_utils::local_ip_for(Some("114.114.114.114"));
            let ip_changed = current_local_ip.is_some() && current_local_ip != last_local_ip;
            if ip_changed {
                info!(
                    "reconnect: PC local IP changed ({:?} -> {:?}); resetting sessions & reconnecting",
                    last_local_ip, current_local_ip
                );
                last_local_ip = current_local_ip;
            }
            let force_reset = is_manual || ip_changed;
            if force_reset {
                let active_ids: Vec<String> = reconnect_state
                    .devices
                    .read()
                    .await
                    .keys()
                    .cloned()
                    .collect();
                if !active_ids.is_empty() {
                    info!(
                        "reconnect: {} resetting {} active session(s)",
                        if is_manual { "manual reconnect" } else { "network change" },
                        active_ids.len()
                    );
                    for id in &active_ids {
                        reconnect_state.request_disconnect(id).await;
                    }
                    let deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(1800);
                    while !reconnect_state.devices.read().await.is_empty()
                        && std::time::Instant::now() < deadline
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
                last_reverse_attempt.clear();
            } else if !reconnect_state.devices.read().await.is_empty() {
                continue;
            }
            let mut candidates: Vec<(std::net::Ipv4Addr, String)> = Vec::new();
            let should_poll_cloud = force_reset
                || last_cloud_poll
                    .map(|t| t.elapsed() >= std::time::Duration::from_secs(20))
                    .unwrap_or(true);
            if should_poll_cloud {
                last_cloud_poll = Some(std::time::Instant::now());
                let cloud_peers =
                    oplus_connect_daemon::cloud_discovery::refresh_cloud_peers(&reconnect_state)
                        .await;
                for peer in cloud_peers {
                    if !candidates.iter().any(|(c_ip, _)| *c_ip == peer.ip) {
                        candidates.push((peer.ip, peer.pdid));
                    }
                }
            }
            for dev in reconnect_state.list_discovered_devices() {
                if let Ok(ip) = dev.ip_address.parse::<std::net::Ipv4Addr>()
                    && !candidates.iter().any(|(c_ip, _)| *c_ip == ip)
                {
                    candidates.push((ip, dev.device_id));
                }
            }
            let cfg = oplus_connect_daemon::adb_bridge::load_or_init_config();
            let trusted_ids: std::collections::HashSet<String> = cfg
                .devices
                .iter()
                .filter_map(|d| d.oppo_device_id.as_deref())
                .map(|id| id.trim().to_ascii_uppercase())
                .filter(|id| !id.is_empty())
                .collect();
            for dev in cfg.devices {
                if let (Some(ip_s), Some(id)) = (dev.last_ip, dev.oppo_device_id)
                    && let Ok(ip) = ip_s.trim().parse::<std::net::Ipv4Addr>()
                    && !candidates.iter().any(|(c_ip, _)| *c_ip == ip)
                {
                    candidates.push((ip, id));
                }
            }
            for (ip, dev_id) in candidates {
                if !reconnect_state.devices.read().await.is_empty() {
                    break;
                }
                let norm_id = dev_id.trim().to_ascii_uppercase();
                // Tier 1: Zero-click same-account Oobkey auto-connect on 10152.
                // Brings up full phone-side "Connected" state + OPPO Share + Panta data channel.
                if trusted_ids.contains(&norm_id) {
                    match oplus_connect_daemon::reverse::connect_oobkey(
                        std::net::IpAddr::V4(ip),
                        oplus_connect_daemon::reverse::REVERSE_SCP_PORT,
                        norm_id.clone(),
                        reconnect_state.clone(),
                    )
                    .await
                    {
                        Ok(()) => {
                            info!(
                                "reconnect: zero-click Oobkey connected to {} ({})",
                                norm_id, ip
                            );
                            break;
                        }
                        Err(e) => {
                            tracing::debug!(
                                "reconnect: Oobkey auto-connect skipped/failed for {} ({}): {}",
                                norm_id,
                                ip,
                                e
                            );
                        }
                    }
                }
                if !reconnect_state.devices.read().await.is_empty() {
                    break;
                }
                // Tier 2: Direct Panta KSC client auto-reconnect on 46888 (data plane fallback).
                let peer = std::net::SocketAddr::new(std::net::IpAddr::V4(ip), 46888);
                let state_ksc = reconnect_state.clone();
                let ksc_dev_id = dev_id.clone();
                let ksc_task = tokio::spawn(async move {
                    let _ = oplus_connect_daemon::panta::connect_client_ksc(
                        peer,
                        &ksc_dev_id,
                        state_ksc,
                    )
                    .await;
                });
                let wait_deadline =
                    std::time::Instant::now() + std::time::Duration::from_secs(5);
                while std::time::Instant::now() < wait_deadline {
                    if !reconnect_state.devices.read().await.is_empty() || ksc_task.is_finished() {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                if !reconnect_state.devices.read().await.is_empty() {
                    break;
                }
                let norm_id = dev_id.trim().to_ascii_uppercase();
                let should_reverse = trusted_ids.contains(&norm_id)
                    && (is_manual
                        || last_reverse_attempt
                            .get(&ip)
                            .map(|t| t.elapsed() >= std::time::Duration::from_secs(120))
                            .unwrap_or(true));
                if should_reverse {
                    last_reverse_attempt.insert(ip, std::time::Instant::now());
                    let state_rev = reconnect_state.clone();
                    let rev_id = norm_id;
                    tokio::spawn(async move {
                        let _ = oplus_connect_daemon::reverse::connect(
                            std::net::IpAddr::V4(ip),
                            rev_id,
                            state_rev,
                        )
                        .await;
                    });
                }
            }
        }
    });
    if adb_keepalive_secs > 0 {
        let adb_state = state.clone();
        servers.spawn(async move {
            let mut tick =
                tokio::time::interval(std::time::Duration::from_secs(adb_keepalive_secs));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut consecutive_failures: u32 = 0;
            let mut last_cloud_reconcile: Option<std::time::Instant> = None;
            tokio::time::sleep(std::time::Duration::from_secs(6)).await;
            loop {
                tick.tick().await;
                let mut candidates: Vec<(String, String)> = Vec::new();
                {
                    let devs = adb_state.devices.read().await;
                    for d in devs.values() {
                        if d.is_connected
                            && let Some(ip) = d.ip_address.as_deref()
                        {
                            let ip_s = ip.trim().to_string();
                            if !candidates.iter().any(|(_, c_ip)| c_ip == &ip_s) {
                                candidates.push((d.device_id.clone(), ip_s));
                            }
                        }
                    }
                }
                let cfg = oplus_connect_daemon::adb_bridge::load_or_init_config();
                let trusted_ids: std::collections::HashSet<String> = cfg
                    .devices
                    .iter()
                    .filter_map(|d| d.oppo_device_id.as_deref())
                    .map(|id| id.trim().to_ascii_uppercase())
                    .filter(|id| !id.is_empty())
                    .collect();
                for dev in adb_state.list_discovered_devices() {
                    let norm_id = dev.device_id.trim().to_ascii_uppercase();
                    if !trusted_ids.contains(&norm_id) {
                        continue;
                    }
                    let ip_s = dev.ip_address.trim().to_string();
                    if !ip_s.is_empty() && !candidates.iter().any(|(_, c_ip)| c_ip == &ip_s) {
                        candidates.push((norm_id, ip_s));
                    }
                }
                for dev in cfg.devices {
                    if let (Some(id), Some(ip)) = (dev.oppo_device_id, dev.last_ip) {
                        let ip_s = ip.trim().to_string();
                        if !candidates.iter().any(|(_, c_ip)| c_ip == &ip_s) {
                            candidates.push((id, ip_s));
                        }
                    }
                }
                let had_candidates = !candidates.is_empty();
                let mut any_ready = false;
                for (dev_id, ip) in candidates {
                    let ready = tokio::task::spawn_blocking(move || {
                        oplus_connect_daemon::adb_bridge::ensure_device_adb_connected(
                            &dev_id, &ip, false,
                        )
                    })
                    .await
                    .unwrap_or(false);
                    if ready {
                        any_ready = true;
                        break;
                    }
                }
                if any_ready {
                    consecutive_failures = 0;
                } else if had_candidates {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    let can_reconcile = last_cloud_reconcile
                        .map(|t| t.elapsed() >= std::time::Duration::from_secs(60))
                        .unwrap_or(true);
                    if consecutive_failures >= 2 && can_reconcile {
                        last_cloud_reconcile = Some(std::time::Instant::now());
                        consecutive_failures = 0;
                        let cloud_peers =
                            oplus_connect_daemon::cloud_discovery::refresh_cloud_peers(
                                &adb_state,
                            )
                            .await;
                        let stale_ids: Vec<(String, String, String)> = {
                            let devs = adb_state.devices.read().await;
                            let mut stale = Vec::new();
                            for peer in &cloud_peers {
                                let norm_pdid = peer.pdid.trim().to_ascii_uppercase();
                                if !trusted_ids.contains(&norm_pdid) {
                                    continue;
                                }
                                let cloud_ip = peer.ip.to_string();
                                for d in devs.values() {
                                    if d.device_id.trim().eq_ignore_ascii_case(&norm_pdid)
                                        && let Some(cur_ip) = d.ip_address.as_deref()
                                        && cur_ip.trim() != cloud_ip
                                    {
                                        stale.push((
                                            d.device_id.clone(),
                                            cur_ip.trim().to_string(),
                                            cloud_ip.clone(),
                                        ));
                                    }
                                }
                            }
                            stale
                        };
                        if !stale_ids.is_empty() {
                            for (dev_id, old_ip, new_ip) in stale_ids {
                                tracing::warn!(
                                    "adb_bridge: stale session for {} (connected={}, cloud={}); resetting to trigger auto-reconnect",
                                    dev_id,
                                    old_ip,
                                    new_ip
                                );
                                adb_state.request_disconnect(&dev_id).await;
                            }
                            adb_state.request_discovery();
                        }
                    }
                }
            }
        });
    }
    servers.spawn(async move {
        ClipboardSync::new(state).run().await;
        Ok(())
    });
    info!("OPLUS CONNECT daemon is ready and listening.");

    let result = tokio::select! {
        result = oplus_connect_daemon::shutdown_signal() => result.map_err(Error::from),
        Some(result) = servers.join_next(), if !servers.is_empty() => {
            match result {
                Ok(Ok(())) => Err(std::io::Error::other("Server stopped unexpectedly").into()),
                Ok(Err(error)) => Err(error),
                Err(error) => Err(error.into()),
            }
        }
    };
    info!("Shutting down OPLUS CONNECT daemon...");
    servers.abort_all();
    while servers.join_next().await.is_some() {}
    let stopped = announcer.shutdown().await.map_err(Error::from);
    info!("Cleanup complete.");
    result.and(stopped)
}
