#[cfg(unix)]
use oplus_connect_daemon::ipc::{
    event_hub::EventHub, runtime::RuntimeDir, uds_http::UdsHttpServer,
};
use oplus_connect_daemon::{clipboard::ClipboardSync, discovery, probe, state::AppState};
use tokio::{net::TcpListener, task::JoinSet};
use tracing::info;
use tracing_subscriber::FmtSubscriber;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let subscriber = FmtSubscriber::builder()
        .with_max_level(oplus_connect_daemon::log_level_from_env())
        .with_target(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;

    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--onboard-adb") {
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
    let state = AppState::new();
    #[cfg(windows)]
    {
        oplus_connect_daemon::win_tray::spawn_tray(state.clone());
        oplus_connect_daemon::win_media_toast::spawn_phone_media_watcher(state.clone());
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
            control.push(TcpListener::bind(("0.0.0.0", port)).await?);
        }
        for port in [46888u16, 46999, 47888, 47999, 48999, 48888] {
            data.push(TcpListener::bind(("0.0.0.0", port)).await?);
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
    servers.spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Let listeners and SDP announcer start first.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        loop {
            tick.tick().await;
            if !reconnect_state.devices.read().await.is_empty() {
                continue;
            }
            let mut candidates: Vec<(std::net::Ipv4Addr, String)> = Vec::new();
            for dev in reconnect_state.list_discovered_devices() {
                if let Ok(ip) = dev.ip_address.parse::<std::net::Ipv4Addr>() {
                    candidates.push((ip, dev.device_id));
                }
            }
            let cfg = oplus_connect_daemon::adb_bridge::load_or_init_config();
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
                let peer = std::net::SocketAddr::new(std::net::IpAddr::V4(ip), 46888);
                let _ = oplus_connect_daemon::panta::connect_client_ksc(
                    peer,
                    &dev_id,
                    reconnect_state.clone(),
                )
                .await;
            }
        }
    });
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
