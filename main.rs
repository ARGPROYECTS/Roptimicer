#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use anyhow::{Context, Result};
use eframe::egui::{self, Color32, Frame, Margin, Rounding, Stroke, Vec2};
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;
use std::time::{SystemTime, UNIX_EPOCH};
use winreg::enums::*;
use winreg::RegKey;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: HWND,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

const LOG_FILE: &str = "winopt.log";
const HISTORY_FILE: &str = "opt_history.json";
const HIGH_PERF_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";

const GAME_CONFIG_PATH: &str = r"System\GameConfigStore";
const GAME_DVR_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\GameDVR";
const GAME_BAR_PATH: &str = r"Software\Microsoft\GameBar";
const MOUSE_PATH: &str = r"Control Panel\Mouse";
const DESKTOP_WINDOW_PATH: &str = r"Control Panel\Desktop\WindowMetrics";
const DWM_PATH: &str = r"Software\Microsoft\Windows\DWM";
const EXPLORER_ADV_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
const CONTENT_DELIVERY_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";
const CLASSIC_CTX_MENU_PATH: &str =
    r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32";
const DATA_COLLECTION_POLICY_PATH: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\DataCollection";

const CONTROL_PATH: &str = r"SYSTEM\CurrentControlSet\Control\Control";
const MEM_MGMT_PATH: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
const GRAPHICS_DRIVERS_PATH: &str = r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers";
const DWM_CORE_PATH: &str = r"SOFTWARE\Microsoft\Windows\DWM";
const LANMAN_PARAMS_PATH: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
const SYSTEM_PROFILE_PATH: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
const MMCSS_GAMES_PATH: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games";

const SYSMAIN_SERVICE_PATH: &str = r"SYSTEM\CurrentControlSet\Services\SysMain";
const DIAGTRACK_SERVICE_PATH: &str = r"SYSTEM\CurrentControlSet\Services\DiagTrack";
const WERSVC_SERVICE_PATH: &str = r"SYSTEM\CurrentControlSet\Services\WerSvc";
const WSEARCH_SERVICE_PATH: &str = r"SYSTEM\CurrentControlSet\Services\WSearch";
const FAX_SERVICE_PATH: &str = r"SYSTEM\CurrentControlSet\Services\Fax";
const INTERFACES_PATH: &str =
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";

const PROC_SUBGROUP_GUID: &str = "54533251-82be-4824-96c1-47b60b740d00";
const MIN_CORES_SETTING_GUID: &str = "0cc5b647-c1df-4637-891a-dec35c318583";

fn write_log(level: &str, msg: &str) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!("[{ts}] [{level}] {msg}\n");
    print!("{line}");

    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(LOG_FILE) {
        let _ = file.write_all(line.as_bytes());
    }
}

fn is_running_as_admin() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        );
        CloseHandle(token);

        ok != 0 && elevation.TokenIsElevated != 0
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn relaunch_as_admin() -> Result<()> {
    let exe_path = env::current_exe().context("No se pudo obtener la ruta del ejecutable")?;
    let mut args: Vec<String> = env::args().skip(1).collect();
    if !args.iter().any(|a| a == "--elevated-once") {
        args.push("--elevated-once".to_string());
    }
    let params = args.join(" ");

    let verb = to_wide("runas");
    let file = to_wide(&exe_path.to_string_lossy());
    let param_w = to_wide(&params);

    let code = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            if params.is_empty() {
                std::ptr::null()
            } else {
                param_w.as_ptr()
            },
            std::ptr::null(),
            1,
        )
    };

    if code <= 32 {
        anyhow::bail!("UAC cancelado o fallo al solicitar Administrador (codigo {code})");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Basic,
    Advanced,
    History,
    Logs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum ParamKind {
    // Basicos
    HighPerformancePower,
    GameDvrFullFse,
    DisableGameDvrAndBar,
    DisableMouseAccel,
    ReduceVisualEffects,
    ExplorerAndClassicMenu,
    PrivacyAndAdsBasic,
    CleanTempAndDns,
    // Avanzados
    DisableCoreParking,
    Win32PrioritySeparation,
    MmcssAndSystemProfile,
    DisableNetworkThrottling,
    IrpStackSize,
    LargeSystemCache,
    DisableHibernation,
    HwSchMode,
    DisableMpo,
    DisableDynamicTick,
    ForcePlatformTick,
    DisableSysMain,
    DisableDiagTrack,
    DisableWerSvc,
    DisableWSearch,
    DisableFax,
    TcpLowLatencyDeep,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum SavedValue {
    StringVal(Option<String>),
    U32Val(Option<u32>),
    FseSnapshot {
        mode: Option<u32>,
        behavior: Option<u32>,
        honor: Option<u32>,
    },
    DvrBarSnapshot {
        capture: Option<u32>,
        bar_ipc: Option<u32>,
        auto_game_mode: Option<u32>,
    },
    VisualSnapshot {
        min_animate: Option<String>,
        taskbar_anim: Option<u32>,
        enable_transparency: Option<u32>,
    },
    ExplorerSnapshot {
        launch_to: Option<u32>,
        had_classic_key: bool,
    },
    PrivacySnapshot {
        allow_telemetry: Option<u32>,
        content_delivery: Option<u32>,
    },
    MmcssSnapshot {
        resp: Option<u32>,
        prio: Option<u32>,
        sched: Option<String>,
        sfio: Option<String>,
    },
    BcdTickSnapshot {
        had_dynamic_tick: bool,
        had_platform_tick: bool,
    },
    TcpInterfaces(Vec<(String, Option<u32>, Option<u32>, Option<u32>)>),
    NoneVal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AppliedChange {
    kind: ParamKind,
    label: String,
    previous: SavedValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HistoryEntry {
    id: usize,
    changes: Vec<AppliedChange>,
}

struct RoptimicerApp {
    is_admin: bool,
    active_tab: ActiveTab,
    // Basicos
    sel_power: bool,
    sel_fse_full: bool,
    sel_dvr_bar: bool,
    sel_mouse_accel: bool,
    sel_visual_fx: bool,
    sel_explorer_classic: bool,
    sel_privacy_basic: bool,
    sel_clean_temp_dns: bool,
    // Avanzados
    sel_core_parking: bool,
    sel_priority_sep: bool,
    priority_sep_value: u32,
    sel_mmcss_deep: bool,
    system_responsiveness_val: u32,
    sel_net_throttling: bool,
    sel_irp_stack: bool,
    sel_large_sys_cache: bool,
    sel_disable_hibernation: bool,
    sel_hwsch: bool,
    sel_disable_mpo: bool,
    sel_dynamic_tick: bool,
    sel_platform_tick: bool,
    sel_sysmain: bool,
    sel_diagtrack: bool,
    sel_wersvc: bool,
    sel_wsearch: bool,
    sel_fax: bool,
    sel_tcp_deep: bool,
    // Lecturas actuales
    current_power_guid: Option<String>,
    current_fse_mode: Option<u32>,
    current_dvr: Option<u32>,
    current_mouse_speed: Option<String>,
    current_transparency: Option<u32>,
    current_launch_to: Option<u32>,
    current_telemetry_policy: Option<u32>,
    current_priority_sep: Option<u32>,
    current_sys_resp: Option<u32>,
    current_net_throttle: Option<u32>,
    current_irp_stack: Option<u32>,
    current_large_cache: Option<u32>,
    current_hwsch: Option<u32>,
    current_mpo: Option<u32>,
    current_sysmain: Option<u32>,
    current_diagtrack: Option<u32>,
    current_wersvc: Option<u32>,
    current_wsearch: Option<u32>,
    current_fax: Option<u32>,
    tcp_if_count: usize,
    // Estado
    history: Vec<HistoryEntry>,
    status_msg: String,
    log_preview: String,
    theme_applied: bool,
}

impl Default for RoptimicerApp {
    fn default() -> Self {
        let admin = is_running_as_admin();
        write_log(
            "INFO",
            &format!("Inicializando Roptimicer | is_admin={admin} | modo seguro activo."),
        );

        let history = match load_history() {
            Ok(h) => h,
            Err(e) => {
                write_log("WARN", &format!("No se pudo cargar historial previo: {e}"));
                Vec::new()
            }
        };

        let mut app = Self {
            is_admin: admin,
            active_tab: ActiveTab::Basic,
            sel_power: false,
            sel_fse_full: false,
            sel_dvr_bar: false,
            sel_mouse_accel: false,
            sel_visual_fx: false,
            sel_explorer_classic: false,
            sel_privacy_basic: false,
            sel_clean_temp_dns: false,
            sel_core_parking: false,
            sel_priority_sep: false,
            priority_sep_value: 0x26,
            sel_mmcss_deep: false,
            system_responsiveness_val: 0,
            sel_net_throttling: false,
            sel_irp_stack: false,
            sel_large_sys_cache: false,
            sel_disable_hibernation: false,
            sel_hwsch: false,
            sel_disable_mpo: false,
            sel_dynamic_tick: false,
            sel_platform_tick: false,
            sel_sysmain: false,
            sel_diagtrack: false,
            sel_wersvc: false,
            sel_wsearch: false,
            sel_fax: false,
            sel_tcp_deep: false,
            current_power_guid: None,
            current_fse_mode: None,
            current_dvr: None,
            current_mouse_speed: None,
            current_transparency: None,
            current_launch_to: None,
            current_telemetry_policy: None,
            current_priority_sep: None,
            current_sys_resp: None,
            current_net_throttle: None,
            current_irp_stack: None,
            current_large_cache: None,
            current_hwsch: None,
            current_mpo: None,
            current_sysmain: None,
            current_diagtrack: None,
            current_wersvc: None,
            current_wsearch: None,
            current_fax: None,
            tcp_if_count: 0,
            history,
            status_msg: if admin {
                "Listo. Lee la recomendacion y responsabilidad de cada opcion antes de aplicar."
                    .to_string()
            } else {
                "SIN PRIVILEGIOS DE ADMINISTRADOR: cambios bloqueados por seguridad.".to_string()
            },
            log_preview: String::new(),
            theme_applied: false,
        };
        app.refresh_current_values();
        app.reload_log_preview();
        app
    }
}

impl RoptimicerApp {
    fn set_status(&mut self, level: &str, msg: String) {
        write_log(level, &msg);
        self.status_msg = msg;
        self.reload_log_preview();
    }

    fn reload_log_preview(&mut self) {
        self.log_preview = fs::read_to_string(LOG_FILE)
            .unwrap_or_else(|_| "Aun no hay contenido en winopt.log".to_string());
    }

    fn ensure_admin_before_action(&mut self, action_name: &str) -> bool {
        let elevated = is_running_as_admin();
        self.is_admin = elevated;
        if !elevated {
            self.set_status(
                "ERROR",
                format!(
                    "Permiso denegado para '{action_name}': Roptimicer NO tiene permisos de Administrador."
                ),
            );
            return false;
        }
        true
    }

    fn request_admin_now(&mut self) {
        write_log("INFO", "Solicitando elevacion a Administrador por boton...");
        match relaunch_as_admin() {
            Ok(()) => std::process::exit(0),
            Err(e) => self.set_status("ERROR", format!("No se pudo elevar permisos: {e}")),
        }
    }

    fn apply_modern_theme(&mut self, ctx: &egui::Context) {
        if self.theme_applied {
            return;
        }
        let mut style = (*ctx.style()).clone();
        let bg_dark = Color32::from_rgb(13, 14, 18);
        let card_bg = Color32::from_rgb(24, 26, 32);
        let accent_red = Color32::from_rgb(225, 29, 72);
        let text_white = Color32::from_rgb(248, 250, 252);
        let text_muted = Color32::from_rgb(156, 163, 175);

        style.visuals.dark_mode = true;
        style.visuals.panel_fill = bg_dark;
        style.visuals.window_fill = bg_dark;
        style.visuals.extreme_bg_color = Color32::from_rgb(9, 10, 13);
        style.visuals.faint_bg_color = card_bg;
        style.visuals.override_text_color = Some(text_white);
        style.visuals.hyperlink_color = accent_red;
        style.visuals.selection.bg_fill = accent_red.gamma_multiply(0.35);
        style.visuals.selection.stroke = Stroke::new(1.0_f32, accent_red);

        style.visuals.widgets.noninteractive.bg_fill = card_bg;
        style.visuals.widgets.noninteractive.bg_stroke =
            Stroke::new(1.0_f32, Color32::from_rgb(45, 49, 60));
        style.visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, text_muted);
        style.visuals.widgets.noninteractive.rounding = Rounding::same(8.0);

        style.visuals.widgets.inactive.bg_fill = Color32::from_rgb(33, 36, 44);
        style.visuals.widgets.inactive.bg_stroke =
            Stroke::new(1.0_f32, Color32::from_rgb(62, 67, 80));
        style.visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, text_white);
        style.visuals.widgets.inactive.rounding = Rounding::same(6.0);

        style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(48, 52, 64);
        style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, accent_red);
        style.visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, text_white);
        style.visuals.widgets.hovered.rounding = Rounding::same(6.0);

        style.visuals.widgets.active.bg_fill = accent_red;
        style.visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, text_white);
        style.visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, text_white);
        style.visuals.widgets.active.rounding = Rounding::same(6.0);

        style.spacing.item_spacing = Vec2::new(10.0, 8.0);
        style.spacing.button_padding = Vec2::new(14.0, 8.0);

        ctx.set_style(style);
        self.theme_applied = true;
    }

    fn selected_count(&self) -> usize {
        [
            self.sel_power,
            self.sel_fse_full,
            self.sel_dvr_bar,
            self.sel_mouse_accel,
            self.sel_visual_fx,
            self.sel_explorer_classic,
            self.sel_privacy_basic,
            self.sel_clean_temp_dns,
            self.sel_core_parking,
            self.sel_priority_sep,
            self.sel_mmcss_deep,
            self.sel_net_throttling,
            self.sel_irp_stack,
            self.sel_large_sys_cache,
            self.sel_disable_hibernation,
            self.sel_hwsch,
            self.sel_disable_mpo,
            self.sel_dynamic_tick,
            self.sel_platform_tick,
            self.sel_sysmain,
            self.sel_diagtrack,
            self.sel_wersvc,
            self.sel_wsearch,
            self.sel_fax,
            self.sel_tcp_deep,
        ]
        .iter()
        .filter(|&&b| b)
        .count()
    }

    fn select_all_basic(&mut self) {
        self.sel_power = true;
        self.sel_fse_full = true;
        self.sel_dvr_bar = true;
        self.sel_mouse_accel = true;
        self.sel_visual_fx = true;
        self.sel_explorer_classic = true;
        self.sel_privacy_basic = true;
        self.sel_clean_temp_dns = true;
    }

    fn select_all_advanced(&mut self) {
        self.sel_core_parking = true;
        self.sel_priority_sep = true;
        self.sel_mmcss_deep = true;
        self.sel_net_throttling = true;
        self.sel_irp_stack = true;
        self.sel_large_sys_cache = true;
        self.sel_disable_hibernation = true;
        self.sel_hwsch = true;
        self.sel_disable_mpo = true;
        self.sel_dynamic_tick = true;
        self.sel_platform_tick = true;
        self.sel_sysmain = true;
        self.sel_diagtrack = true;
        self.sel_wersvc = true;
        self.sel_wsearch = true;
        self.sel_fax = true;
        self.sel_tcp_deep = true;
    }

    fn clear_selections(&mut self) {
        self.sel_power = false;
        self.sel_fse_full = false;
        self.sel_dvr_bar = false;
        self.sel_mouse_accel = false;
        self.sel_visual_fx = false;
        self.sel_explorer_classic = false;
        self.sel_privacy_basic = false;
        self.sel_clean_temp_dns = false;
        self.sel_core_parking = false;
        self.sel_priority_sep = false;
        self.sel_mmcss_deep = false;
        self.sel_net_throttling = false;
        self.sel_irp_stack = false;
        self.sel_large_sys_cache = false;
        self.sel_disable_hibernation = false;
        self.sel_hwsch = false;
        self.sel_disable_mpo = false;
        self.sel_dynamic_tick = false;
        self.sel_platform_tick = false;
        self.sel_sysmain = false;
        self.sel_diagtrack = false;
        self.sel_wersvc = false;
        self.sel_wsearch = false;
        self.sel_fax = false;
        self.sel_tcp_deep = false;
    }

    fn refresh_current_values(&mut self) {
        self.is_admin = is_running_as_admin();
        self.current_power_guid = get_active_power_guid().ok().flatten();
        self.current_fse_mode = get_hkcu_u32(GAME_CONFIG_PATH, "GameDVR_FSEBehaviorMode");
        self.current_dvr = get_hkcu_u32(GAME_DVR_PATH, "AppCaptureEnabled");
        self.current_mouse_speed = get_hkcu_string(MOUSE_PATH, "MouseSpeed");
        self.current_transparency = get_hkcu_u32(DWM_PATH, "EnableTransparency");
        self.current_launch_to = get_hkcu_u32(EXPLORER_ADV_PATH, "LaunchTo");
        self.current_telemetry_policy = get_hklm_u32(DATA_COLLECTION_POLICY_PATH, "AllowTelemetry");
        self.current_priority_sep = get_hklm_u32(CONTROL_PATH, "Win32PrioritySeparation");
        self.current_sys_resp = get_hklm_u32(SYSTEM_PROFILE_PATH, "SystemResponsiveness");
        self.current_net_throttle = get_hklm_u32(SYSTEM_PROFILE_PATH, "NetworkThrottlingIndex");
        self.current_irp_stack = get_hklm_u32(LANMAN_PARAMS_PATH, "IRPStackSize");
        self.current_large_cache = get_hklm_u32(MEM_MGMT_PATH, "LargeSystemCache");
        self.current_hwsch = get_hklm_u32(GRAPHICS_DRIVERS_PATH, "HwSchMode");
        self.current_mpo = get_hklm_u32(DWM_CORE_PATH, "OverlayTestMode");
        self.current_sysmain = get_hklm_u32(SYSMAIN_SERVICE_PATH, "Start");
        self.current_diagtrack = get_hklm_u32(DIAGTRACK_SERVICE_PATH, "Start");
        self.current_wersvc = get_hklm_u32(WERSVC_SERVICE_PATH, "Start");
        self.current_wsearch = get_hklm_u32(WSEARCH_SERVICE_PATH, "Start");
        self.current_fax = get_hklm_u32(FAX_SERVICE_PATH, "Start");
        self.tcp_if_count = list_tcp_interface_guids().len();

        write_log(
            "INFO",
            &format!(
                "Lectura actual (admin={}) -> Power={:?}, FSE={:?}, DVR={:?}, Mouse={:?}, Transp={:?}, LaunchTo={:?}, Telemetry={:?}, PrioSep={:?}, SysResp={:?}, NetThrot={:?}, IRP={:?}, LargeCache={:?}, HwSch={:?}, MPO={:?}, SysMain={:?}, DiagTrack={:?}, WerSvc={:?}, WSearch={:?}, Fax={:?}, TcpIfs={}",
                self.is_admin,
                self.current_power_guid,
                self.current_fse_mode,
                self.current_dvr,
                self.current_mouse_speed,
                self.current_transparency,
                self.current_launch_to,
                self.current_telemetry_policy,
                self.current_priority_sep,
                self.current_sys_resp,
                self.current_net_throttle,
                self.current_irp_stack,
                self.current_large_cache,
                self.current_hwsch,
                self.current_mpo,
                self.current_sysmain,
                self.current_diagtrack,
                self.current_wersvc,
                self.current_wsearch,
                self.current_fax,
                self.tcp_if_count
            ),
        );
    }

    fn apply_selected(&mut self) {
        if !self.ensure_admin_before_action("aplicar optimizaciones") {
            return;
        }

        if self.selected_count() == 0 {
            self.set_status("INFO", "No seleccionaste ningun parametro.".to_string());
            return;
        }

        write_log(
            "INFO",
            "Permisos de Administrador verificados. Aplicando seleccion...",
        );
        let mut applied = Vec::new();

        // --- BASICOS ---
        if self.sel_power {
            match get_active_power_guid() {
                Ok(prev_guid) => {
                    if let Err(e) = set_power_scheme(HIGH_PERF_GUID) {
                        self.set_status("ERROR", format!("Error en plan de energia: {e}"));
                        return;
                    }
                    applied.push(AppliedChange {
                        kind: ParamKind::HighPerformancePower,
                        label: "[Basico] Plan Alto rendimiento".to_string(),
                        previous: SavedValue::StringVal(prev_guid),
                    });
                }
                Err(e) => {
                    self.set_status("ERROR", format!("No se pudo leer plan de energia: {e}"));
                    return;
                }
            }
        }

        if self.sel_fse_full {
            let snap = SavedValue::FseSnapshot {
                mode: get_hkcu_u32(GAME_CONFIG_PATH, "GameDVR_FSEBehaviorMode"),
                behavior: get_hkcu_u32(GAME_CONFIG_PATH, "GameDVR_FSEBehavior"),
                honor: get_hkcu_u32(GAME_CONFIG_PATH, "GameDVR_HonorUserFSEBehaviorMode"),
            };
            if let Err(e) = set_hkcu_u32(GAME_CONFIG_PATH, "GameDVR_FSEBehaviorMode", 2)
                .and_then(|_| set_hkcu_u32(GAME_CONFIG_PATH, "GameDVR_FSEBehavior", 2))
                .and_then(|_| {
                    set_hkcu_u32(GAME_CONFIG_PATH, "GameDVR_HonorUserFSEBehaviorMode", 1)
                })
            {
                self.set_status("ERROR", format!("Error en FSE completo: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::GameDvrFullFse,
                label: "[Basico] FSE completo (Mode=2, Behavior=2, Honor=1)".to_string(),
                previous: snap,
            });
        }

        if self.sel_dvr_bar {
            let snap = SavedValue::DvrBarSnapshot {
                capture: get_hkcu_u32(GAME_DVR_PATH, "AppCaptureEnabled"),
                bar_ipc: get_hkcu_u32(GAME_BAR_PATH, "UseGameBarForIPC"),
                auto_game_mode: get_hkcu_u32(GAME_BAR_PATH, "AutoGameModeEnabled"),
            };
            if let Err(e) = set_hkcu_u32(GAME_DVR_PATH, "AppCaptureEnabled", 0)
                .and_then(|_| set_hkcu_u32(GAME_BAR_PATH, "UseGameBarForIPC", 0))
                .and_then(|_| set_hkcu_u32(GAME_BAR_PATH, "AutoGameModeEnabled", 1))
            {
                self.set_status("ERROR", format!("Error en DVR/GameBar: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::DisableGameDvrAndBar,
                label: "[Basico] DVR off + GameBar IPC off + GameMode on".to_string(),
                previous: snap,
            });
        }

        if self.sel_mouse_accel {
            let prev_speed = get_hkcu_string(MOUSE_PATH, "MouseSpeed");
            if let Err(e) = set_hkcu_string(MOUSE_PATH, "MouseSpeed", "0") {
                self.set_status("ERROR", format!("Error en MouseSpeed: {e}"));
                return;
            }
            let _ = set_hkcu_string(MOUSE_PATH, "MouseThreshold1", "0");
            let _ = set_hkcu_string(MOUSE_PATH, "MouseThreshold2", "0");
            applied.push(AppliedChange {
                kind: ParamKind::DisableMouseAccel,
                label: "[Basico] Mouse sin aceleracion (MouseSpeed = 0)".to_string(),
                previous: SavedValue::StringVal(prev_speed),
            });
        }

        if self.sel_visual_fx {
            let snap = SavedValue::VisualSnapshot {
                min_animate: get_hkcu_string(DESKTOP_WINDOW_PATH, "MinAnimate"),
                taskbar_anim: get_hkcu_u32(EXPLORER_ADV_PATH, "TaskbarAnimations"),
                enable_transparency: get_hkcu_u32(DWM_PATH, "EnableTransparency"),
            };
            let _ = set_hkcu_string(DESKTOP_WINDOW_PATH, "MinAnimate", "0");
            let _ = set_hkcu_u32(EXPLORER_ADV_PATH, "TaskbarAnimations", 0);
            let _ = set_hkcu_u32(DWM_PATH, "EnableTransparency", 0);
            applied.push(AppliedChange {
                kind: ParamKind::ReduceVisualEffects,
                label: "[Basico] Efectos visuales y transparencia reducidos".to_string(),
                previous: snap,
            });
        }

        if self.sel_explorer_classic {
            let had_key = RegKey::predef(HKEY_CURRENT_USER)
                .open_subkey(CLASSIC_CTX_MENU_PATH)
                .is_ok();
            let snap = SavedValue::ExplorerSnapshot {
                launch_to: get_hkcu_u32(EXPLORER_ADV_PATH, "LaunchTo"),
                had_classic_key: had_key,
            };
            let _ = set_hkcu_u32(EXPLORER_ADV_PATH, "LaunchTo", 1);
            if let Ok((k, _)) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(CLASSIC_CTX_MENU_PATH) {
                let _ = k.set_value("", &"");
            }
            applied.push(AppliedChange {
                kind: ParamKind::ExplorerAndClassicMenu,
                label: "[Basico] Explorador en Este equipo + menu contextual clasico".to_string(),
                previous: snap,
            });
        }

        if self.sel_privacy_basic {
            let snap = SavedValue::PrivacySnapshot {
                allow_telemetry: get_hklm_u32(DATA_COLLECTION_POLICY_PATH, "AllowTelemetry"),
                content_delivery: get_hkcu_u32(
                    CONTENT_DELIVERY_PATH,
                    "SubscribedContent-338388Enabled",
                ),
            };
            let _ = set_hklm_u32(DATA_COLLECTION_POLICY_PATH, "AllowTelemetry", 0);
            let _ = set_hkcu_u32(CONTENT_DELIVERY_PATH, "SubscribedContent-338388Enabled", 0);
            applied.push(AppliedChange {
                kind: ParamKind::PrivacyAndAdsBasic,
                label: "[Basico] Telemetria (AllowTelemetry=0) y sugerencias desactivadas".to_string(),
                previous: snap,
            });
        }

        if self.sel_clean_temp_dns {
            let removed = clean_user_temp_deep();
            let _ = Command::new("ipconfig").args(["/flushdns"]).output();
            write_log("INFO", "DNS cache limpiada con ipconfig /flushdns.");
            applied.push(AppliedChange {
                kind: ParamKind::CleanTempAndDns,
                label: format!("[Basico] %TEMP% ({removed} borrados) + flushdns"),
                previous: SavedValue::NoneVal,
            });
        }

        // --- AVANZADOS ---
        if self.sel_core_parking {
            let active_guid = match get_active_power_guid() {
                Ok(Some(g)) => g,
                _ => HIGH_PERF_GUID.to_string(),
            };
            let prev_ac = get_power_setting_value(&active_guid, true).ok();
            if let Err(e) = set_core_parking_100(&active_guid) {
                self.set_status(
                    "ERROR",
                    format!("Error al deshabilitar Core Parking: {e}"),
                );
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::DisableCoreParking,
                label: "[Avanzado] Core Parking 100% nucleos activos".to_string(),
                previous: SavedValue::U32Val(prev_ac),
            });
        }

        if self.sel_priority_sep {
            let prev = get_hklm_u32(CONTROL_PATH, "Win32PrioritySeparation");
            if let Err(e) = set_hklm_u32(
                CONTROL_PATH,
                "Win32PrioritySeparation",
                self.priority_sep_value,
            ) {
                self.set_status("ERROR", format!("Error en Win32PrioritySeparation: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::Win32PrioritySeparation,
                label: format!(
                    "[Avanzado] Win32PrioritySeparation = {}",
                    self.priority_sep_value
                ),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_mmcss_deep {
            let snap = SavedValue::MmcssSnapshot {
                resp: get_hklm_u32(SYSTEM_PROFILE_PATH, "SystemResponsiveness"),
                prio: get_hklm_u32(MMCSS_GAMES_PATH, "Priority"),
                sched: get_hklm_string(MMCSS_GAMES_PATH, "Scheduling Category"),
                sfio: get_hklm_string(MMCSS_GAMES_PATH, "SFIO Priority"),
            };
            if let Err(e) = set_mmcss_games_profile_deep(self.system_responsiveness_val) {
                self.set_status("ERROR", format!("Error en MMCSS/SystemProfile: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::MmcssAndSystemProfile,
                label: format!(
                    "[Avanzado] MMCSS Games (Prio=6, High) + SysResp={}",
                    self.system_responsiveness_val
                ),
                previous: snap,
            });
        }

        if self.sel_net_throttling {
            let prev = get_hklm_u32(SYSTEM_PROFILE_PATH, "NetworkThrottlingIndex");
            if let Err(e) =
                set_hklm_u32(SYSTEM_PROFILE_PATH, "NetworkThrottlingIndex", 0xffff_ffff)
            {
                self.set_status("ERROR", format!("Error en NetworkThrottlingIndex: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::DisableNetworkThrottling,
                label: "[Avanzado] NetworkThrottlingIndex = 0xFFFFFFFF".to_string(),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_irp_stack {
            let prev = get_hklm_u32(LANMAN_PARAMS_PATH, "IRPStackSize");
            if let Err(e) = set_hklm_u32(LANMAN_PARAMS_PATH, "IRPStackSize", 20) {
                self.set_status("ERROR", format!("Error en IRPStackSize: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::IrpStackSize,
                label: "[Avanzado] IRPStackSize = 20".to_string(),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_large_sys_cache {
            let prev = get_hklm_u32(MEM_MGMT_PATH, "LargeSystemCache");
            if let Err(e) = set_hklm_u32(MEM_MGMT_PATH, "LargeSystemCache", 1) {
                self.set_status("ERROR", format!("Error en LargeSystemCache: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::LargeSystemCache,
                label: "[Avanzado] LargeSystemCache = 1".to_string(),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_disable_hibernation {
            let _ = Command::new("powercfg").args(["/h", "off"]).output();
            applied.push(AppliedChange {
                kind: ParamKind::DisableHibernation,
                label: "[Avanzado] Hibernacion desactivada (powercfg /h off)".to_string(),
                previous: SavedValue::NoneVal,
            });
        }

        if self.sel_hwsch {
            let prev = get_hklm_u32(GRAPHICS_DRIVERS_PATH, "HwSchMode");
            if let Err(e) = set_hklm_u32(GRAPHICS_DRIVERS_PATH, "HwSchMode", 2) {
                self.set_status("ERROR", format!("Error en HwSchMode: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::HwSchMode,
                label: "[Avanzado] HAGS HwSchMode = 2 (requiere reinicio)".to_string(),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_disable_mpo {
            let prev = get_hklm_u32(DWM_CORE_PATH, "OverlayTestMode");
            if let Err(e) = set_hklm_u32(DWM_CORE_PATH, "OverlayTestMode", 5) {
                self.set_status("ERROR", format!("Error en OverlayTestMode: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::DisableMpo,
                label: "[Avanzado] MPO OverlayTestMode = 5".to_string(),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_dynamic_tick {
            let had = bcd_has_value("disabledynamictick");
            match run_bcdedit(&["/set", "disabledynamictick", "yes"]) {
                Ok(()) => applied.push(AppliedChange {
                    kind: ParamKind::DisableDynamicTick,
                    label: "[Avanzado] bcdedit disabledynamictick = yes (reinicio)".to_string(),
                    previous: SavedValue::BcdTickSnapshot {
                        had_dynamic_tick: had,
                        had_platform_tick: false,
                    },
                }),
                Err(e) => {
                    self.set_status("ERROR", format!("Error en disabledynamictick: {e}"));
                    return;
                }
            }
        }

        if self.sel_platform_tick {
            let had = bcd_has_value("useplatformtick");
            match run_bcdedit(&["/set", "useplatformtick", "yes"]) {
                Ok(()) => applied.push(AppliedChange {
                    kind: ParamKind::ForcePlatformTick,
                    label: "[Avanzado] bcdedit useplatformtick = yes (reinicio)".to_string(),
                    previous: SavedValue::BcdTickSnapshot {
                        had_dynamic_tick: false,
                        had_platform_tick: had,
                    },
                }),
                Err(e) => {
                    self.set_status("ERROR", format!("Error en useplatformtick: {e}"));
                    return;
                }
            }
        }

        if self.sel_sysmain {
            let prev = get_hklm_u32(SYSMAIN_SERVICE_PATH, "Start");
            if let Err(e) = set_hklm_u32(SYSMAIN_SERVICE_PATH, "Start", 4) {
                self.set_status("ERROR", format!("Error al cambiar SysMain: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::DisableSysMain,
                label: "[Avanzado] Servicio SysMain Start = 4".to_string(),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_diagtrack {
            let prev = get_hklm_u32(DIAGTRACK_SERVICE_PATH, "Start");
            if let Err(e) = set_hklm_u32(DIAGTRACK_SERVICE_PATH, "Start", 4) {
                self.set_status("ERROR", format!("Error al cambiar DiagTrack: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::DisableDiagTrack,
                label: "[Avanzado] Servicio DiagTrack Start = 4".to_string(),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_wersvc {
            let prev = get_hklm_u32(WERSVC_SERVICE_PATH, "Start");
            if let Err(e) = set_hklm_u32(WERSVC_SERVICE_PATH, "Start", 4) {
                self.set_status("ERROR", format!("Error al cambiar WerSvc: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::DisableWerSvc,
                label: "[Avanzado] Servicio WerSvc Start = 4".to_string(),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_wsearch {
            let prev = get_hklm_u32(WSEARCH_SERVICE_PATH, "Start");
            if let Err(e) = set_hklm_u32(WSEARCH_SERVICE_PATH, "Start", 4) {
                self.set_status("ERROR", format!("Error al cambiar WSearch: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::DisableWSearch,
                label: "[Avanzado] Servicio WSearch Start = 4".to_string(),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_fax {
            let prev = get_hklm_u32(FAX_SERVICE_PATH, "Start");
            if let Err(e) = set_hklm_u32(FAX_SERVICE_PATH, "Start", 4) {
                self.set_status("ERROR", format!("Error al cambiar Fax: {e}"));
                return;
            }
            applied.push(AppliedChange {
                kind: ParamKind::DisableFax,
                label: "[Avanzado] Servicio Fax Start = 4".to_string(),
                previous: SavedValue::U32Val(prev),
            });
        }

        if self.sel_tcp_deep {
            match apply_tcp_low_latency_deep() {
                Ok(prev_list) => {
                    let count = prev_list.len();
                    applied.push(AppliedChange {
                        kind: ParamKind::TcpLowLatencyDeep,
                        label: format!(
                            "[Avanzado] TCP profundos (Ack=1, NoDelay=1, TTL=64) en {count} if(s)"
                        ),
                        previous: SavedValue::TcpInterfaces(prev_list),
                    });
                }
                Err(e) => {
                    self.set_status("ERROR", format!("Error en TCP profundos: {e}"));
                    return;
                }
            }
        }

        let next_id = self.history.last().map(|h| h.id + 1).unwrap_or(1);
        self.history.push(HistoryEntry {
            id: next_id,
            changes: applied,
        });

        if let Err(e) = save_history(&self.history) {
            self.clear_selections();
            self.refresh_current_values();
            self.set_status(
                "ERROR",
                format!("Cambios aplicados, pero fallo al guardar historial: {e}"),
            );
            return;
        }

        self.clear_selections();
        self.refresh_current_values();
        self.set_status(
            "INFO",
            format!("Aplicado con exito en Roptimicer (Registro #{next_id})."),
        );
    }

    fn revert_entry_by_index(&mut self, idx: usize) {
        if !self.ensure_admin_before_action("revertir cambios") {
            return;
        }

        if idx >= self.history.len() {
            return;
        }
        let entry = self.history.remove(idx);
        write_log(
            "INFO",
            &format!("Permisos confirmados. Revirtiendo registro #{}...", entry.id),
        );

        for change in entry.changes.into_iter().rev() {
            match (change.kind, change.previous) {
                (ParamKind::HighPerformancePower, SavedValue::StringVal(Some(guid))) => {
                    if let Err(e) = set_power_scheme(&guid) {
                        self.set_status("ERROR", format!("Error al restaurar energia: {e}"));
                        return;
                    }
                }
                (
                    ParamKind::GameDvrFullFse,
                    SavedValue::FseSnapshot {
                        mode,
                        behavior,
                        honor,
                    },
                ) => {
                    restore_u32_hkcu(GAME_CONFIG_PATH, "GameDVR_FSEBehaviorMode", mode);
                    restore_u32_hkcu(GAME_CONFIG_PATH, "GameDVR_FSEBehavior", behavior);
                    restore_u32_hkcu(GAME_CONFIG_PATH, "GameDVR_HonorUserFSEBehaviorMode", honor);
                }
                (
                    ParamKind::DisableGameDvrAndBar,
                    SavedValue::DvrBarSnapshot {
                        capture,
                        bar_ipc,
                        auto_game_mode,
                    },
                ) => {
                    restore_u32_hkcu(GAME_DVR_PATH, "AppCaptureEnabled", capture);
                    restore_u32_hkcu(GAME_BAR_PATH, "UseGameBarForIPC", bar_ipc);
                    restore_u32_hkcu(GAME_BAR_PATH, "AutoGameModeEnabled", auto_game_mode);
                }
                (ParamKind::DisableMouseAccel, SavedValue::StringVal(Some(val))) => {
                    let _ = set_hkcu_string(MOUSE_PATH, "MouseSpeed", &val);
                }
                (ParamKind::DisableMouseAccel, SavedValue::StringVal(None)) => {
                    let _ = delete_hkcu_value(MOUSE_PATH, "MouseSpeed");
                }
                (
                    ParamKind::ReduceVisualEffects,
                    SavedValue::VisualSnapshot {
                        min_animate,
                        taskbar_anim,
                        enable_transparency,
                    },
                ) => {
                    match min_animate {
                        Some(v) => {
                            let _ = set_hkcu_string(DESKTOP_WINDOW_PATH, "MinAnimate", &v);
                        }
                        None => {
                            let _ = delete_hkcu_value(DESKTOP_WINDOW_PATH, "MinAnimate");
                        }
                    }
                    restore_u32_hkcu(EXPLORER_ADV_PATH, "TaskbarAnimations", taskbar_anim);
                    restore_u32_hkcu(DWM_PATH, "EnableTransparency", enable_transparency);
                }
                (
                    ParamKind::ExplorerAndClassicMenu,
                    SavedValue::ExplorerSnapshot {
                        launch_to,
                        had_classic_key,
                    },
                ) => {
                    restore_u32_hkcu(EXPLORER_ADV_PATH, "LaunchTo", launch_to);
                    if !had_classic_key {
                        if let Ok(k) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
                            r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}",
                            KEY_WRITE | KEY_READ,
                        ) {
                            let _ = k.delete_subkey_all("InprocServer32");
                        }
                    }
                }
                (
                    ParamKind::PrivacyAndAdsBasic,
                    SavedValue::PrivacySnapshot {
                        allow_telemetry,
                        content_delivery,
                    },
                ) => {
                    restore_u32_hklm(DATA_COLLECTION_POLICY_PATH, "AllowTelemetry", allow_telemetry);
                    restore_u32_hkcu(
                        CONTENT_DELIVERY_PATH,
                        "SubscribedContent-338388Enabled",
                        content_delivery,
                    );
                }
                (ParamKind::CleanTempAndDns, SavedValue::NoneVal) => {
                    write_log("INFO", "Limpieza de %TEMP% / DNS no requiere restauracion.");
                }
                (ParamKind::DisableCoreParking, SavedValue::U32Val(Some(prev_val))) => {
                    if let Ok(Some(active_guid)) = get_active_power_guid() {
                        let _ = restore_core_parking(&active_guid, prev_val);
                    }
                }
                (ParamKind::Win32PrioritySeparation, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(CONTROL_PATH, "Win32PrioritySeparation", val);
                }
                (
                    ParamKind::MmcssAndSystemProfile,
                    SavedValue::MmcssSnapshot {
                        resp,
                        prio,
                        sched,
                        sfio,
                    },
                ) => {
                    restore_u32_hklm(SYSTEM_PROFILE_PATH, "SystemResponsiveness", resp);
                    restore_u32_hklm(MMCSS_GAMES_PATH, "Priority", prio);
                    restore_str_hklm(MMCSS_GAMES_PATH, "Scheduling Category", sched);
                    restore_str_hklm(MMCSS_GAMES_PATH, "SFIO Priority", sfio);
                }
                (ParamKind::DisableNetworkThrottling, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(SYSTEM_PROFILE_PATH, "NetworkThrottlingIndex", val);
                }
                (ParamKind::IrpStackSize, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(LANMAN_PARAMS_PATH, "IRPStackSize", val);
                }
                (ParamKind::LargeSystemCache, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(MEM_MGMT_PATH, "LargeSystemCache", val);
                }
                (ParamKind::DisableHibernation, SavedValue::NoneVal) => {
                    let _ = Command::new("powercfg").args(["/h", "on"]).output();
                }
                (ParamKind::HwSchMode, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(GRAPHICS_DRIVERS_PATH, "HwSchMode", val);
                }
                (ParamKind::DisableMpo, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(DWM_CORE_PATH, "OverlayTestMode", val);
                }
                (
                    ParamKind::DisableDynamicTick,
                    SavedValue::BcdTickSnapshot {
                        had_dynamic_tick, ..
                    },
                ) => {
                    if !had_dynamic_tick {
                        let _ = run_bcdedit(&["/deletevalue", "disabledynamictick"]);
                    }
                }
                (
                    ParamKind::ForcePlatformTick,
                    SavedValue::BcdTickSnapshot {
                        had_platform_tick, ..
                    },
                ) => {
                    if !had_platform_tick {
                        let _ = run_bcdedit(&["/deletevalue", "useplatformtick"]);
                    }
                }
                (ParamKind::DisableSysMain, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(SYSMAIN_SERVICE_PATH, "Start", val.or(Some(2)));
                }
                (ParamKind::DisableDiagTrack, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(DIAGTRACK_SERVICE_PATH, "Start", val.or(Some(2)));
                }
                (ParamKind::DisableWerSvc, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(WERSVC_SERVICE_PATH, "Start", val.or(Some(3)));
                }
                (ParamKind::DisableWSearch, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(WSEARCH_SERVICE_PATH, "Start", val.or(Some(2)));
                }
                (ParamKind::DisableFax, SavedValue::U32Val(val)) => {
                    restore_u32_hklm(FAX_SERVICE_PATH, "Start", val.or(Some(3)));
                }
                (ParamKind::TcpLowLatencyDeep, SavedValue::TcpInterfaces(list)) => {
                    restore_tcp_interfaces_deep(&list);
                }
                _ => {}
            }
        }

        if let Err(e) = save_history(&self.history) {
            self.refresh_current_values();
            self.set_status(
                "ERROR",
                format!("Revertido, pero fallo al actualizar historial: {e}"),
            );
            return;
        }

        self.refresh_current_values();
        self.set_status(
            "INFO",
            format!("Registro #{} devuelto a su estado anterior.", entry.id),
        );
    }
}

fn card_frame() -> Frame {
    Frame::none()
        .fill(Color32::from_rgb(24, 26, 32))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(45, 49, 60)))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(16.0))
}

fn render_option_row(
    ui: &mut egui::Ui,
    checked: &mut bool,
    title: &str,
    current_label: &str,
    badge: &str,
    badge_color: Color32,
    description: &str,
    responsibility: &str,
) {
    ui.add_space(4.0);
    Frame::none()
        .fill(Color32::from_rgb(18, 20, 25))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(36, 40, 50)))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(12.0, 10.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.checkbox(checked, egui::RichText::new(title).strong());
                ui.colored_label(badge_color, format!("[{badge}]"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.weak(current_label);
                });
            });
            ui.add_space(3.0);
            ui.label(
                egui::RichText::new(description).color(Color32::from_rgb(210, 214, 222)),
            );
            ui.label(
                egui::RichText::new(format!("Responsabilidad / Nota: {responsibility}"))
                    .small()
                    .color(Color32::from_rgb(156, 163, 175)),
            );
        });
}

impl eframe::App for RoptimicerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.apply_modern_theme(ctx);

        let rec_color = Color32::from_rgb(74, 222, 128);
        let opt_color = Color32::from_rgb(96, 165, 250);
        let warn_color = Color32::from_rgb(251, 191, 36);

        egui::TopBottomPanel::top("top_bar")
            .frame(
                Frame::none()
                    .fill(Color32::from_rgb(17, 19, 24))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(42, 46, 56)))
                    .inner_margin(Margin::symmetric(16.0, 12.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(
                        egui::RichText::new("ROPTIMICER")
                            .strong()
                            .color(Color32::WHITE),
                    );
                    ui.colored_label(Color32::from_rgb(225, 29, 72), "UI");
                    ui.separator();

                    if self.is_admin {
                        ui.colored_label(rec_color, "[ADMIN ACTIVO]");
                    } else {
                        ui.colored_label(Color32::from_rgb(248, 113, 113), "[SIN ADMIN]");
                        if ui.small_button("Solicitar Admin").clicked() {
                            self.request_admin_now();
                        }
                    }

                    if ui
                        .selectable_label(self.active_tab == ActiveTab::Basic, "Basico")
                        .clicked()
                    {
                        self.active_tab = ActiveTab::Basic;
                    }
                    if ui
                        .selectable_label(self.active_tab == ActiveTab::Advanced, "Avanzado")
                        .clicked()
                    {
                        self.active_tab = ActiveTab::Advanced;
                    }
                    if ui
                        .selectable_label(
                            self.active_tab == ActiveTab::History,
                            format!("Historial ({})", self.history.len()),
                        )
                        .clicked()
                    {
                        self.active_tab = ActiveTab::History;
                    }
                    if ui
                        .selectable_label(self.active_tab == ActiveTab::Logs, "Logs")
                        .clicked()
                    {
                        self.reload_log_preview();
                        self.active_tab = ActiveTab::Logs;
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Refrescar lectura").clicked() {
                            self.refresh_current_values();
                            self.set_status(
                                "INFO",
                                "Lectura actual refrescada (sin cambios).".to_string(),
                            );
                        }
                    });
                });
            });

        egui::TopBottomPanel::bottom("bottom_bar")
            .frame(
                Frame::none()
                    .fill(Color32::from_rgb(17, 19, 24))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(42, 46, 56)))
                    .inner_margin(Margin::symmetric(16.0, 10.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(&self.status_msg)
                            .color(Color32::from_rgb(209, 213, 219)),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let count = self.selected_count();
                        let can_apply = self.is_admin && count > 0;
                        let btn = egui::Button::new(
                            egui::RichText::new(format!("Aplicar seleccionados ({count})")).strong(),
                        )
                        .fill(if can_apply {
                            Color32::from_rgb(225, 29, 72)
                        } else {
                            Color32::from_rgb(38, 41, 50)
                        });

                        if ui.add_enabled(can_apply, btn).clicked() {
                            self.apply_selected();
                        }
                        if count > 0 && ui.button("Limpiar seleccion").clicked() {
                            self.clear_selections();
                        }
                    });
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(6.0);
                match self.active_tab {
                    ActiveTab::Basic => {
                        card_frame().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("OPTIMIZACIONES BASICAS (USO DIARIO Y BASE)")
                                        .strong()
                                        .color(Color32::from_rgb(225, 29, 72)),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Seleccionar todos").clicked() {
                                            self.select_all_basic();
                                        }
                                    },
                                );
                            });
                            ui.weak("Ajustes generales y estables. Ideales para empezar sin alterar el nucleo ni servicios criticos.");
                            ui.add_space(6.0);

                            render_option_row(
                                ui,
                                &mut self.sel_power,
                                "Plan de energia Alto rendimiento",
                                &format!(
                                    "Actual: {}",
                                    self.current_power_guid.as_deref().unwrap_or("No detectado")
                                ),
                                "Recomendado",
                                rec_color,
                                "Evita que Windows reduzca frecuencias de CPU agresivamente en sesiones activas.",
                                "En laptops o equipos con refrigeracion ajustada puede elevar temperaturas y consumo.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_fse_full,
                                "Pantalla completa exclusiva optimizada (FSE)",
                                &format!(
                                    "Mode: {}",
                                    self.current_fse_mode
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Recomendado",
                                rec_color,
                                "Ajusta GameDVR_FSEBehaviorMode, FSEBehavior y HonorUserFSEBehaviorMode para mejor entrega de cuadros.",
                                "Algunos juegos modernos o overlays funcionan distinto en exclusivo vs borderless; revierte si notas alt-tab lento.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_dvr_bar,
                                "Desactivar captura DVR / GameBar IPC y activar GameMode",
                                &format!(
                                    "DVR: {}",
                                    self.current_dvr
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Recomendado",
                                rec_color,
                                "Reduce procesos en segundo plano asociados a grabacion por defecto y habilita Modo Juego.",
                                "Si usas Xbox Game Bar o grabacion nativa de Windows, dejara de capturar en segundo plano.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_mouse_accel,
                                "Desactivar aceleracion del mouse (MouseSpeed = 0)",
                                &format!(
                                    "Actual: {}",
                                    self.current_mouse_speed.as_deref().unwrap_or("Sin definir")
                                ),
                                "Recomendado",
                                rec_color,
                                "Busca una respuesta 1:1 mas predecible en el puntero al moverlo rapido o despacio.",
                                "Si ya estas acostumbrado a aceleracion de Windows, puede sentirse distinto al inicio.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_visual_fx,
                                "Reducir animaciones y transparencia DWM",
                                &format!(
                                    "Transp: {}",
                                    self.current_transparency
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Opcional",
                                opt_color,
                                "Desactiva animaciones de ventanas/barra y efectos de transparencia para aliviar el compositor.",
                                "Es un cambio estetico: la interfaz se ve mas directa y sobria, sin translucidez.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_explorer_classic,
                                "Abrir Explorador en Este equipo + menu contextual clasico",
                                &format!(
                                    "LaunchTo: {}",
                                    self.current_launch_to
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Opcional",
                                opt_color,
                                "Muestra tus unidades directo al abrir el Explorador y restaura el menu contextual clasico en Windows 11.",
                                "Comodidad de flujo de trabajo; puedes revertirlo en un clic desde Historial.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_privacy_basic,
                                "Reducir telemetria (AllowTelemetry=0) y sugerencias",
                                &format!(
                                    "Policy: {}",
                                    self.current_telemetry_policy
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Opcional",
                                opt_color,
                                "Limita el envio de datos de diagnostico y desactiva sugerencias promocionales en el sistema.",
                                "Algunas funciones de diagnostico o recomendaciones integradas dejaran de enviar datos.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_clean_temp_dns,
                                "Limpiar temporales (%TEMP%) y vaciar cache DNS",
                                "Limpieza puntual",
                                "Recomendado",
                                rec_color,
                                "Elimina archivos temporales desbloqueados del usuario y limpia la cache DNS local.",
                                "Los archivos en uso por programas abiertos se omiten; no es reversible pero es seguro.",
                            );
                        });
                    }
                    ActiveTab::Advanced => {
                        card_frame().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("CPU, SCHEDULER, MEMORIA Y GPU (AVANZADO)")
                                        .strong()
                                        .color(Color32::from_rgb(225, 29, 72)),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Seleccionar todos").clicked() {
                                            self.select_all_advanced();
                                        }
                                    },
                                );
                            });
                            ui.weak("Opciones de alto impacto. Responsabilidad del usuario: prueba por bloques, observa y revierte si algo no te convence.");
                            ui.add_space(6.0);

                            render_option_row(
                                ui,
                                &mut self.sel_core_parking,
                                "Deshabilitar Core Parking (100% nucleos activos)",
                                "powercfg -> 100%",
                                "Precaucion",
                                warn_color,
                                "Evita que nucleos entren en reposo profundo y reduce latencia al despertar hilos.",
                                "Aumenta consumo y calor en reposo; en CPUs modernos bien refrigerados suele ser util en juegos.",
                            );

                            ui.horizontal(|ui| {
                                ui.checkbox(
                                    &mut self.sel_priority_sep,
                                    egui::RichText::new("Win32PrioritySeparation").strong(),
                                );
                                ui.colored_label(warn_color, "[Precaucion]");
                                ui.label("Valor:");
                                ui.add(
                                    egui::DragValue::new(&mut self.priority_sep_value).range(0..=63),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.weak(format!(
                                            "Actual: {}",
                                            self.current_priority_sep
                                                .map(|v| v.to_string())
                                                .unwrap_or_else(|| "Sin definir".to_string())
                                        ));
                                    },
                                );
                            });
                            ui.weak("Ajusta como Windows reparte ciclos entre ventana activa y fondo (ej. 38 / 0x26). Si notas tirones en multitarea, revierte.");

                            render_option_row(
                                ui,
                                &mut self.sel_mmcss_deep,
                                "Perfil MMCSS Games (Prio=6, High) + SystemResponsiveness",
                                &format!(
                                    "SysResp actual: {}",
                                    self.current_sys_resp
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Precaucion",
                                warn_color,
                                "Prioriza tareas multimedia/juegos en el planificador MMCSS y ajusta la reserva de CPU para fondo.",
                                "Valores muy bajos de SystemResponsiveness (como 0) pueden restar margen a tareas en segundo plano.",
                            );
                            ui.horizontal(|ui| {
                                ui.label("SystemResponsiveness (0-100):");
                                ui.add(
                                    egui::DragValue::new(&mut self.system_responsiveness_val)
                                        .range(0..=100),
                                );
                            });

                            render_option_row(
                                ui,
                                &mut self.sel_large_sys_cache,
                                "LargeSystemCache = 1 (Memory Management)",
                                &format!(
                                    "Actual: {}",
                                    self.current_large_cache
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Precaucion",
                                warn_color,
                                "Prioriza la cache del sistema sobre el espacio de trabajo de aplicaciones en memoria.",
                                "En equipos de uso general o gaming con muchas apps abiertas puede reducir memoria disponible para apps.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_disable_hibernation,
                                "Desactivar hibernacion / inicio rapido (powercfg /h off)",
                                "powercfg /h",
                                "Precaucion",
                                warn_color,
                                "Elimina hiberfil.sys y desactiva el inicio rapido hibrido de Windows.",
                                "Libera espacio en disco y evita estados corruptos de hibernacion, pero pierdes Hibernar e inicio rapido.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_hwsch,
                                "Hardware-Accelerated GPU Scheduling (HwSchMode = 2)",
                                &format!(
                                    "Actual: {}",
                                    self.current_hwsch
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Opcional",
                                opt_color,
                                "Permite que la GPU gestione directamente su propia programacion de memoria de video.",
                                "Requiere reiniciar; en algunos juegos o drivers puede ayudar o empeorar el frame pacing segun tu GPU.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_disable_mpo,
                                "Ajustar MPO (OverlayTestMode = 5)",
                                &format!(
                                    "Actual: {}",
                                    self.current_mpo
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Precaucion",
                                warn_color,
                                "Modifica el comportamiento de Multi-Plane Overlay en el compositor grafico.",
                                "Usado en ciertos casos de parpadeo/stuttering en GPU; si no tienes fallos de overlay, pruebalo con cautela.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_dynamic_tick,
                                "BCD: disabledynamictick = yes",
                                "bcdedit",
                                "Precaucion",
                                warn_color,
                                "Desactiva el tick dinamico en el cargador de arranque para temporizacion mas constante.",
                                "Requiere reiniciar; es un cambio de arranque del sistema. Revierte desde Historial si notas problemas.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_platform_tick,
                                "BCD: useplatformtick = yes",
                                "bcdedit",
                                "Precaucion",
                                warn_color,
                                "Fuerza el uso del temporizador de plataforma en el arranque.",
                                "Requiere reiniciar; su efecto varia segun placa base y CPU. Mide y revierte si no mejora.",
                            );
                        });

                        ui.add_space(12.0);
                        card_frame().show(ui, |ui| {
                            ui.label(
                                egui::RichText::new("RED, I/O Y SERVICIOS (AVANZADO)")
                                    .strong()
                                    .color(Color32::from_rgb(225, 29, 72)),
                            );
                            ui.add_space(4.0);

                            render_option_row(
                                ui,
                                &mut self.sel_net_throttling,
                                "Deshabilitar NetworkThrottlingIndex (0xFFFFFFFF)",
                                &format!(
                                    "Actual: {}",
                                    self.current_net_throttle
                                        .map(|v| format!("0x{:X}", v))
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Opcional",
                                opt_color,
                                "Elimina el limite de procesamiento de paquetes multimedia en red.",
                                "Util si notas latencia o tirones en trafico multimedia/red; revierte si no aporta beneficio.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_irp_stack,
                                "Aumentar IRPStackSize = 20",
                                &format!(
                                    "Actual: {}",
                                    self.current_irp_stack
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Opcional",
                                opt_color,
                                "Amplia el tamano de pila IRP en LanmanServer para ciertos escenarios de red/archivos.",
                                "Cambio de registro de red local; revierte si no lo necesitas.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_tcp_deep,
                                "TCP baja latencia (TcpAckFrequency=1, TCPNoDelay=1, TTL=64)",
                                &format!("Interfaces: {}", self.tcp_if_count),
                                "Precaucion",
                                warn_color,
                                "Reduce agrupacion de confirmaciones TCP y ajusta TTL en interfaces detectadas.",
                                "Aplica a interfaces en el registro; si notas comportamiento anomalo en alguna red, revierte.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_sysmain,
                                "Deshabilitar servicio SysMain / Superfetch (Start = 4)",
                                &format!(
                                    "Start: {}",
                                    self.current_sysmain
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Opcional",
                                opt_color,
                                "Detiene la precarga predictiva de aplicaciones en memoria/disco.",
                                "En SSDs modernos suele notarse poco y en algunos casos puede hacer que apps tarden mas en abrir.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_diagtrack,
                                "Deshabilitar telemetria DiagTrack (Start = 4)",
                                &format!(
                                    "Start: {}",
                                    self.current_diagtrack
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Opcional",
                                opt_color,
                                "Deshabilita el servicio de seguimiento de diagnostico conectado.",
                                "Reduce actividad en segundo plano; algunas herramientas de diagnostico de Windows dependen de el.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_wersvc,
                                "Deshabilitar informe de errores WerSvc (Start = 4)",
                                &format!(
                                    "Start: {}",
                                    self.current_wersvc
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Opcional",
                                opt_color,
                                "Evita que el servicio de informe de errores de Windows se ejecute en segundo plano.",
                                "No veras reportes automaticos de fallos del sistema al cerrarse aplicaciones.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_wsearch,
                                "Deshabilitar indexacion Windows Search (Start = 4)",
                                &format!(
                                    "Start: {}",
                                    self.current_wsearch
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Precaucion",
                                warn_color,
                                "Detiene el indexado continuo de archivos para reducir uso de disco/CPU.",
                                "Las busquedas de archivos en Windows seran mas lentas al no contar con indice previo.",
                            );

                            render_option_row(
                                ui,
                                &mut self.sel_fax,
                                "Deshabilitar servicio Fax (Start = 4)",
                                &format!(
                                    "Start: {}",
                                    self.current_fax
                                        .map(|v| v.to_string())
                                        .unwrap_or_else(|| "Sin definir".to_string())
                                ),
                                "Recomendado",
                                rec_color,
                                "Deshabilita un servicio heredado que casi nadie utiliza en equipos modernos.",
                                "Solo afectaria si usas fax por modem/linea telefonica en el equipo.",
                            );
                        });
                    }
                    ActiveTab::History => {
                        if self.history.is_empty() {
                            card_frame().show(ui, |ui| {
                                ui.label("Aun no hay cambios aplicados ni respaldos guardados.");
                            });
                        } else {
                            let mut revert_idx: Option<usize> = None;
                            for (i, entry) in self.history.iter().enumerate().rev() {
                                ui.add_space(8.0);
                                card_frame().show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(format!("Registro #{}", entry.id))
                                                .strong(),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui
                                                    .add_enabled(
                                                        self.is_admin,
                                                        egui::Button::new("Revertir cambio"),
                                                    )
                                                    .clicked()
                                                {
                                                    revert_idx = Some(i);
                                                }
                                            },
                                        );
                                    });
                                    for c in &entry.changes {
                                        ui.weak(format!("• {}", c.label));
                                    }
                                });
                            }
                            if let Some(idx) = revert_idx {
                                self.revert_entry_by_index(idx);
                            }
                        }
                    }
                    ActiveTab::Logs => {
                        card_frame().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("REGISTRO DE EVENTOS (winopt.log)")
                                        .strong()
                                        .color(Color32::from_rgb(225, 29, 72)),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Recargar log").clicked() {
                                            self.reload_log_preview();
                                        }
                                    },
                                );
                            });
                            ui.add_space(6.0);
                            ui.monospace(&self.log_preview);
                        });
                    }
                }
            });
        });
    }
}

fn main() -> Result<()> {
    write_log("INFO", "Arrancando Roptimicer...");

    let args: Vec<String> = env::args().collect();
    let already_tried_elevate = args.iter().any(|a| a == "--elevated-once");

    if !is_running_as_admin() {
        write_log(
            "WARN",
            "El proceso no tiene permisos de Administrador al iniciar.",
        );
        if !already_tried_elevate {
            write_log(
                "INFO",
                "Solicitando elevacion UAC via ShellExecuteW ('runas')...",
            );
            match relaunch_as_admin() {
                Ok(()) => {
                    write_log(
                        "INFO",
                        "Solicitud UAC lanzada; cerrando instancia no elevada.",
                    );
                    return Ok(());
                }
                Err(e) => {
                    write_log(
                        "ERROR",
                        &format!("No se pudo elevar al iniciar (se abrira bloqueada): {e}"),
                    );
                }
            }
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 680.0])
            .with_min_inner_size([760.0, 500.0]),
        ..Default::default()
    };

    let res = eframe::run_native(
        "Roptimicer",
        options,
        Box::new(|_cc| Ok(Box::new(RoptimicerApp::default()))),
    );

    if let Err(ref e) = res {
        write_log("ERROR", &format!("eframe::run_native fallo: {e}"));
    }

    res.map_err(|e| anyhow::anyhow!("Error al iniciar la ventana GUI: {e}"))?;
    write_log("INFO", "Roptimicer cerrado limpiamente.");
    Ok(())
}

fn clean_user_temp_deep() -> usize {
    let mut removed = 0usize;
    let temp_dir: Option<PathBuf> = env::var_os("TEMP").map(PathBuf::from);
    if let Some(dir) = temp_dir {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let res = if p.is_dir() {
                    fs::remove_dir_all(&p)
                } else {
                    fs::remove_file(&p)
                };
                if res.is_ok() {
                    removed += 1;
                }
            }
        }
    }
    write_log(
        "INFO",
        &format!("Limpieza profunda de %TEMP%: {removed} elementos eliminados."),
    );
    removed
}

fn bcd_has_value(name: &str) -> bool {
    let Ok(out) = Command::new("bcdedit").args(["/enum", "{current}"]).output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    text.contains(&name.to_lowercase())
}

fn run_bcdedit(args: &[&str]) -> Result<()> {
    let out = Command::new("bcdedit")
        .args(args)
        .output()
        .context("No se pudo ejecutar bcdedit")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        anyhow::bail!("bcdedit fallo: {stderr} {stdout}");
    }
    Ok(())
}

fn load_history() -> Result<Vec<HistoryEntry>> {
    if !Path::new(HISTORY_FILE).exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(HISTORY_FILE)?;
    let data = serde_json::from_str(&text)?;
    Ok(data)
}

fn save_history(history: &[HistoryEntry]) -> Result<()> {
    let json = serde_json::to_string_pretty(history)?;
    fs::write(HISTORY_FILE, json)?;
    Ok(())
}

fn get_active_power_guid() -> Result<Option<String>> {
    let out = Command::new("powercfg")
        .args(["/getactivescheme"])
        .output()
        .context("No se pudo ejecutar powercfg /getactivescheme")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let guid = stdout
        .split_whitespace()
        .find(|t| t.len() == 36 && t.chars().filter(|c| *c == '-').count() == 4)
        .map(|s| s.to_string());
    Ok(guid)
}

fn set_power_scheme(guid: &str) -> Result<()> {
    let status = Command::new("powercfg")
        .args(["/setactive", guid])
        .status()
        .context("Fallo al ejecutar powercfg /setactive")?;
    if !status.success() {
        anyhow::bail!("powercfg /setactive devolvio error");
    }
    Ok(())
}

fn get_power_setting_value(scheme_guid: &str, ac: bool) -> Result<u32> {
    let out = Command::new("powercfg")
        .args([
            "/query",
            scheme_guid,
            PROC_SUBGROUP_GUID,
            MIN_CORES_SETTING_GUID,
        ])
        .output()
        .context("No se pudo consultar powercfg /query para Core Parking")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let target_prefix = if ac {
        "Current AC Power Setting Index:"
    } else {
        "Current DC Power Setting Index:"
    };

    for line in stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix(target_prefix) {
            let hex_str = rest.trim().trim_start_matches("0x").trim_start_matches("0X");
            if let Ok(val) = u32::from_str_radix(hex_str, 16) {
                return Ok(val);
            }
        }
    }
    anyhow::bail!("No se pudo parsear el valor de Core Parking desde powercfg")
}

fn set_core_parking_100(scheme_guid: &str) -> Result<()> {
    let s1 = Command::new("powercfg")
        .args([
            "/setacvalueindex",
            scheme_guid,
            PROC_SUBGROUP_GUID,
            MIN_CORES_SETTING_GUID,
            "100",
        ])
        .status()
        .context("Fallo al establecer AC Core Parking en 100%")?;
    if !s1.success() {
        anyhow::bail!("powercfg /setacvalueindex devolvio error");
    }

    let s2 = Command::new("powercfg")
        .args([
            "/setdcvalueindex",
            scheme_guid,
            PROC_SUBGROUP_GUID,
            MIN_CORES_SETTING_GUID,
            "100",
        ])
        .status()
        .context("Fallo al establecer DC Core Parking en 100%")?;
    if !s2.success() {
        anyhow::bail!("powercfg /setdcvalueindex devolvio error");
    }

    set_power_scheme(scheme_guid)?;
    Ok(())
}

fn restore_core_parking(scheme_guid: &str, prev_val: u32) -> Result<()> {
    let val_str = prev_val.to_string();
    let _ = Command::new("powercfg")
        .args([
            "/setacvalueindex",
            scheme_guid,
            PROC_SUBGROUP_GUID,
            MIN_CORES_SETTING_GUID,
            &val_str,
        ])
        .status();
    let _ = Command::new("powercfg")
        .args([
            "/setdcvalueindex",
            scheme_guid,
            PROC_SUBGROUP_GUID,
            MIN_CORES_SETTING_GUID,
            &val_str,
        ])
        .status();
    set_power_scheme(scheme_guid)?;
    Ok(())
}

fn set_mmcss_games_profile_deep(sys_resp: u32) -> Result<()> {
    set_hklm_u32(SYSTEM_PROFILE_PATH, "SystemResponsiveness", sys_resp)?;
    let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(MMCSS_GAMES_PATH)?;
    key.set_value("Priority", &6u32)?;
    key.set_value("Scheduling Category", &"High")?;
    key.set_value("SFIO Priority", &"High")?;
    key.set_value("Background Only", &"False")?;
    Ok(())
}

fn list_tcp_interface_guids() -> Vec<String> {
    let mut guids = Vec::new();
    if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(INTERFACES_PATH) {
        for sub in key.enum_keys().flatten() {
            if sub.starts_with('{') && sub.ends_with('}') {
                guids.push(sub);
            }
        }
    }
    guids
}

fn apply_tcp_low_latency_deep() -> Result<Vec<(String, Option<u32>, Option<u32>, Option<u32>)>> {
    let mut saved = Vec::new();
    let guids = list_tcp_interface_guids();

    for guid in guids {
        let if_path = format!(r"{INTERFACES_PATH}\{guid}");
        let prev_ack = get_hklm_u32(&if_path, "TcpAckFrequency");
        let prev_nodelay = get_hklm_u32(&if_path, "TCPNoDelay");
        let prev_ttl = get_hklm_u32(&if_path, "DefaultTTL");

        if let Ok((key, _)) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(&if_path) {
            if key.set_value("TcpAckFrequency", &1u32).is_ok()
                && key.set_value("TCPNoDelay", &1u32).is_ok()
                && key.set_value("DefaultTTL", &64u32).is_ok()
            {
                saved.push((guid, prev_ack, prev_nodelay, prev_ttl));
            }
        }
    }

    Ok(saved)
}

fn restore_tcp_interfaces_deep(list: &[(String, Option<u32>, Option<u32>, Option<u32>)]) {
    for (guid, prev_ack, prev_nodelay, prev_ttl) in list {
        let if_path = format!(r"{INTERFACES_PATH}\{guid}");
        restore_u32_hklm(&if_path, "TcpAckFrequency", *prev_ack);
        restore_u32_hklm(&if_path, "TCPNoDelay", *prev_nodelay);
        restore_u32_hklm(&if_path, "DefaultTTL", *prev_ttl);
    }
}

fn restore_u32_hkcu(path: &str, name: &str, val: Option<u32>) {
    match val {
        Some(v) => {
            let _ = set_hkcu_u32(path, name, v);
        }
        None => {
            let _ = delete_hkcu_value(path, name);
        }
    }
}

fn restore_u32_hklm(path: &str, name: &str, val: Option<u32>) {
    match val {
        Some(v) => {
            let _ = set_hklm_u32(path, name, v);
        }
        None => {
            let _ = delete_hklm_value(path, name);
        }
    }
}

fn restore_str_hklm(path: &str, name: &str, val: Option<String>) {
    match val {
        Some(v) => {
            if let Ok((key, _)) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(path) {
                let _ = key.set_value(name, &v);
            }
        }
        None => {
            let _ = delete_hklm_value(path, name);
        }
    }
}

fn get_hkcu_u32(path: &str, name: &str) -> Option<u32> {
    let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey(path).ok()?;
    key.get_value::<u32, _>(name).ok()
}

fn set_hkcu_u32(path: &str, name: &str, value: u32) -> Result<()> {
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(path)?;
    key.set_value(name, &value)?;
    Ok(())
}

fn delete_hkcu_value(path: &str, name: &str) -> Result<()> {
    if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(path, KEY_WRITE) {
        let _ = key.delete_value(name);
    }
    Ok(())
}

fn get_hklm_u32(path: &str, name: &str) -> Option<u32> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path).ok()?;
    key.get_value::<u32, _>(name).ok()
}

fn set_hklm_u32(path: &str, name: &str, value: u32) -> Result<()> {
    let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(path)?;
    key.set_value(name, &value)?;
    Ok(())
}

fn delete_hklm_value(path: &str, name: &str) -> Result<()> {
    if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_WRITE) {
        let _ = key.delete_value(name);
    }
    Ok(())
}

fn get_hkcu_string(path: &str, name: &str) -> Option<String> {
    let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey(path).ok()?;
    key.get_value::<String, _>(name).ok()
}

fn set_hkcu_string(path: &str, name: &str, value: &str) -> Result<()> {
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(path)?;
    key.set_value(name, &value)?;
    Ok(())
}

fn get_hklm_string(path: &str, name: &str) -> Option<String> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path).ok()?;
    key.get_value::<String, _>(name).ok()
}