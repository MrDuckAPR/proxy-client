//! Windows kill switch на Windows Filtering Platform (WFP).
//!
//! Идея: в собственной WFP-подсистеме (sublayer с максимальным весом) ставим
//! блокирующий фильтр на исходящие TCP/UDP-подключения IPv4/IPv6, а поверх него
//! разрешаем только:
//! - сам процесс Vela (ему нужно ходить к прокси-серверу и обновлениям);
//! - loopback (локальный mixed-прокси и CDP/UI);
//! - интерфейс Wintun "Vela" (трафик приложений, который уже завёрнут в TUN);
//! - DHCP и ICMPv6 NDP/MLD — без них ломаются аренда адресов и IPv6-соседство.
//!
//! Фильтры живут в динамической WFP-сессии: при штатном выключении мы удаляем
//! их явно, а при аварийном завершении процесса Windows убирает их сама.
//! Это сознательный fail-open на уровне ОС: иначе падение Vela оставило бы
//! пользователя без сети и без удобного способа снять блокировку.
//!
//! Ограничение: фильтры стоят на `ALE_AUTH_CONNECT`, то есть проверяют новые
//! ALE-потоки. Уже установленные до включения kill switch соединения не
//! разрываются. Слой `ALE_FLOW_ESTABLISHED` для block/permit не предназначен:
//! документация Microsoft прямо запрещает возвращать там вердикт.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_FLAGS_ALL_SET,
    FWP_MATCH_TYPE, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT32, FWP_UINT8, FWP_UINT64, FWP_VALUE0,
    FWP_VALUE0_0, FWPM_ACTION0, FWPM_ACTION0_0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

const TUN_ALIAS: &str = "Vela";

/// Служебные протоколы, которым разрешено проходить вне TUN.
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
/// DHCPv4-сервер слушает broadcast 255.255.255.255:67.
const DHCPV4_BROADCAST: u32 = u32::MAX;

/// Вес подсистемы: выше MPSSVC, чтобы наш verdict имел приоритет.
const SUBLAYER_WEIGHT: u16 = 0xFFFF;
/// Веса фильтров внутри подсистемы. Для FWP_UINT8 WFP допускает только
/// индексы диапазонов 0–15; разрешения обязаны быть выше block-all.
const WEIGHT_APP: u8 = 5;
const WEIGHT_LOOPBACK: u8 = 4;
const WEIGHT_TUN: u8 = 3;
const WEIGHT_SERVICE: u8 = 2;
const WEIGHT_BLOCK: u8 = 1;

/// Уникальный ключ подсистемы Vela. Стабилен между запусками: по нему удобно
/// искать/удалять подсистему, если процесс завершился нештатно.
const SUBLAYER_KEY: u128 = 0x6a3d9f60_2c2f_4c5b_9d7e_1a8b0c4e5f61;

pub struct KillSwitch {
    engine: usize,
    sublayer: GUID,
    /// id всех добавленных фильтров (включая TUN).
    filters: Vec<u64>,
    /// LUID интерфейса Wintun, для которого сейчас стоят permit-фильтры.
    tun_luid: Option<u64>,
    tun_filters: Vec<u64>,
}

impl KillSwitch {
    /// Включить kill switch. Требует прав администратора.
    pub fn enable() -> Result<Self, String> {
        let mut engine: HANDLE = ptr::null_mut();
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..unsafe { std::mem::zeroed() }
        };
        let rc = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut engine,
            )
        };
        if rc != 0 {
            return Err(wfp_error("FwpmEngineOpen0", rc));
        }

        let sublayer = GUID::from_u128(SUBLAYER_KEY);
        let sublayer_name = wide("Vela kill switch");
        let sublayer_obj = FWPM_SUBLAYER0 {
            subLayerKey: sublayer,
            displayData: FWPM_DISPLAY_DATA0 {
                name: sublayer_name.as_ptr() as *mut u16,
                description: ptr::null_mut(),
            },
            flags: 0,
            providerKey: ptr::null_mut(),
            providerData: FWP_BYTE_BLOB { size: 0, data: ptr::null_mut() },
            weight: SUBLAYER_WEIGHT,
        };
        let rc = unsafe { FwpmSubLayerAdd0(engine, &sublayer_obj, ptr::null_mut()) };
        if rc != 0 {
            unsafe { FwpmEngineClose0(engine) };
            return Err(wfp_error("FwpmSubLayerAdd0", rc));
        }

        let mut ks = Self {
            engine: engine as usize,
            sublayer,
            filters: Vec::new(),
            tun_luid: None,
            tun_filters: Vec::new(),
        };

        let exe = std::env::current_exe()
            .map_err(|e| format!("Kill switch WFP: не удалось определить путь к Vela: {e}"))?;
        if let Err(e) = ks.install_base(&exe) {
            ks.cleanup();
            return Err(e);
        }
        if let Err(e) = ks.set_tun_interface() {
            ks.cleanup();
            return Err(e);
        }
        Ok(ks)
    }

    /// Разрешить трафик через актуальный интерфейс Wintun. Вызывать после
    /// каждого подключения TUN: адаптер пересоздаётся и LUID может измениться.
    pub fn set_tun_interface(&mut self) -> Result<(), String> {
        let Some(luid) = tun_luid() else {
            // Адаптера ещё нет — это нормально до первого подключения TUN.
            return Ok(());
        };
        if self.tun_luid == Some(luid) {
            return Ok(());
        }

        let old = std::mem::take(&mut self.tun_filters);
        for id in &old {
            self.delete_filter(*id);
        }
        self.filters.retain(|id| !old.contains(id));

        let mut luid_value = luid;
        let mut conditions = [condition_u64(
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            &mut luid_value,
        )];
        let mut added = Vec::new();
        for (layer, family) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "IPv4"),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "IPv6"),
        ] {
            match self.add_checked(
                layer,
                &format!("Vela kill switch: TUN {family}"),
                WEIGHT_TUN,
                FWP_ACTION_PERMIT,
                &mut conditions,
            ) {
                Ok(id) => added.push(id),
                Err(e) => {
                    for id in added.drain(..) {
                        self.delete_filter(id);
                        self.filters.retain(|x| *x != id);
                    }
                    return Err(e);
                }
            }
        }
        self.tun_filters = added;
        self.tun_luid = Some(luid);
        Ok(())
    }

    fn install_base(&mut self, exe: &Path) -> Result<(), String> {
        let app_id = app_id_blob(exe)?;
        let result = (|| -> Result<(), String> {
            let mut app_condition = [condition_blob(FWPM_CONDITION_ALE_APP_ID, app_id)];
            for (layer, family) in [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "IPv4"),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "IPv6"),
            ] {
                self.add_checked(
                    layer,
                    &format!("Vela kill switch: Vela {family}"),
                    WEIGHT_APP,
                    FWP_ACTION_PERMIT,
                    &mut app_condition,
                )?;
            }

            let mut loopback_condition = [condition_u32(
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                FWP_CONDITION_FLAG_IS_LOOPBACK,
            )];
            for (layer, family) in [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "IPv4"),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "IPv6"),
            ] {
                self.add_checked(
                    layer,
                    &format!("Vela kill switch: loopback {family}"),
                    WEIGHT_LOOPBACK,
                    FWP_ACTION_PERMIT,
                    &mut loopback_condition,
                )?;
            }

            self.install_service_permits()?;

            self.add_checked(
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                "Vela kill switch: block all IPv4",
                WEIGHT_BLOCK,
                FWP_ACTION_BLOCK,
                &mut [],
            )?;
            self.add_checked(
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                "Vela kill switch: block all IPv6",
                WEIGHT_BLOCK,
                FWP_ACTION_BLOCK,
                &mut [],
            )?;
            Ok(())
        })();
        free_blob(app_id);
        result
    }

    /// Узкие разрешения для служебного трафика вне TUN. Без DHCP
    /// физический адаптер потеряет аренду адреса, без NDP — IPv6-соседство.
    fn install_service_permits(&mut self) -> Result<(), String> {
        // DHCPv4: 0.0.0.0:68 -> 255.255.255.255:67.
        let mut dhcp4 = [
            condition_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
            condition_u16(FWPM_CONDITION_IP_LOCAL_PORT, 68),
            condition_u16(FWPM_CONDITION_IP_REMOTE_PORT, 67),
            condition_u32(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                DHCPV4_BROADCAST,
            ),
        ];
        self.add_checked(
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            "Vela kill switch: DHCP IPv4",
            WEIGHT_SERVICE,
            FWP_ACTION_PERMIT,
            &mut dhcp4,
        )?;

        // DHCPv6: клиент 546 -> сервер 547. Адрес сервера может быть
        // multicast или link-local unicast, поэтому порты — достаточный фильтр.
        let mut dhcp6 = [
            condition_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
            condition_u16(FWPM_CONDITION_IP_LOCAL_PORT, 546),
            condition_u16(FWPM_CONDITION_IP_REMOTE_PORT, 547),
        ];
        self.add_checked(
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            "Vela kill switch: DHCP IPv6",
            WEIGHT_SERVICE,
            FWP_ACTION_PERMIT,
            &mut dhcp6,
        )?;

        // Router Solicitation (ICMPv6 133) — только на ff02::2.
        let mut all_routers = FWP_BYTE_ARRAY16 {
            byteArray16: [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02],
        };
        let mut rs = [
            condition_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_ICMPV6),
            condition_u16(FWPM_CONDITION_IP_LOCAL_PORT, 133),
            condition_u16(FWPM_CONDITION_IP_REMOTE_PORT, 0),
            condition_bytes16(FWPM_CONDITION_IP_REMOTE_ADDRESS, &mut all_routers),
        ];
        self.add_checked(
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            "Vela kill switch: NDP router solicitation",
            WEIGHT_SERVICE,
            FWP_ACTION_PERMIT,
            &mut rs,
        )?;

        // Neighbor Solicitation (135) и Advertisement (136). Адрес назначения
        // может быть multicast или unicast, поэтому фильтруем только тип/код.
        for (icmp_type, label) in [(135u16, "solicitation"), (136, "advertisement")] {
            let mut ndp = [
                condition_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_ICMPV6),
                condition_u16(FWPM_CONDITION_IP_LOCAL_PORT, icmp_type),
                condition_u16(FWPM_CONDITION_IP_REMOTE_PORT, 0),
            ];
            self.add_checked(
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                &format!("Vela kill switch: NDP {label}"),
                WEIGHT_SERVICE,
                FWP_ACTION_PERMIT,
                &mut ndp,
            )?;
        }

        Ok(())
    }

    fn add_checked(
        &mut self,
        layer: GUID,
        name: &str,
        weight: u8,
        action: FWP_ACTION_TYPE,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<u64, String> {
        let id = add_filter(
            self.engine as HANDLE,
            layer,
            self.sublayer,
            name,
            weight,
            action,
            conditions,
        )?;
        self.filters.push(id);
        Ok(id)
    }

    fn delete_filter(&self, id: u64) {
        if self.engine != 0 {
            unsafe { FwpmFilterDeleteById0(self.engine as HANDLE, id) };
        }
    }

    fn cleanup(&mut self) {
        if self.engine == 0 {
            return;
        }
        let engine = self.engine as HANDLE;
        for id in self.filters.drain(..) {
            unsafe { FwpmFilterDeleteById0(engine, id) };
        }
        self.tun_filters.clear();
        self.tun_luid = None;
        unsafe {
            FwpmSubLayerDeleteByKey0(engine, &self.sublayer);
            FwpmEngineClose0(engine);
        }
        self.engine = 0;
    }
}

impl Drop for KillSwitch {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn add_filter(
    engine: HANDLE,
    layer: GUID,
    sublayer: GUID,
    name: &str,
    weight: u8,
    action: FWP_ACTION_TYPE,
    conditions: &mut [FWPM_FILTER_CONDITION0],
) -> Result<u64, String> {
    let display_name = wide(name);
    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.displayData = FWPM_DISPLAY_DATA0 {
        name: display_name.as_ptr() as *mut u16,
        description: ptr::null_mut(),
    };
    filter.layerKey = layer;
    filter.subLayerKey = sublayer;
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: FWP_VALUE0_0 { uint8: weight },
    };
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = if conditions.is_empty() {
        ptr::null_mut()
    } else {
        conditions.as_mut_ptr()
    };
    filter.action = FWPM_ACTION0 {
        r#type: action,
        Anonymous: FWPM_ACTION0_0 {
            filterType: GUID::from_u128(0),
        },
    };

    let mut id: u64 = 0;
    let rc = unsafe { FwpmFilterAdd0(engine, &filter, ptr::null_mut(), &mut id) };
    if rc != 0 {
        return Err(wfp_error("FwpmFilterAdd0", rc));
    }
    Ok(id)
}

fn condition_blob(field: GUID, blob: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: blob },
        },
    }
}

fn condition_bytes16(field: GUID, value: *mut FWP_BYTE_ARRAY16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_ARRAY16_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { byteArray16: value },
        },
    }
}

fn condition_u8(field: GUID, value: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: value },
        },
    }
}

fn condition_u16(field: GUID, value: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: value },
        },
    }
}

fn condition_u32(field: GUID, match_type: FWP_MATCH_TYPE, value: u32) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint32: value },
        },
    }
}

fn condition_u64(field: GUID, value: *mut u64) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: value },
        },
    }
}

fn app_id_blob(path: &Path) -> Result<*mut FWP_BYTE_BLOB, String> {
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    name.push(0);
    let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
    let rc = unsafe { FwpmGetAppIdFromFileName0(name.as_ptr(), &mut blob) };
    if rc != 0 {
        return Err(wfp_error(
            &format!("FwpmGetAppIdFromFileName0 ({})", path.display()),
            rc,
        ));
    }
    if blob.is_null() {
        return Err("Kill switch WFP: WFP вернул пустой AppId".into());
    }
    Ok(blob)
}

fn free_blob(blob: *mut FWP_BYTE_BLOB) {
    if !blob.is_null() {
        let mut raw = blob as *mut c_void;
        unsafe { FwpmFreeMemory0(&mut raw) };
    }
}

fn tun_luid() -> Option<u64> {
    let name = wide(TUN_ALIAS);
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    let rc = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
    if rc == 0 {
        Some(unsafe { luid.Value })
    } else {
        None
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wfp_error(op: &str, code: u32) -> String {
    let detail = if code == 5 {
        "доступ запрещён: запустите Vela от имени администратора".to_string()
    } else {
        std::io::Error::from_raw_os_error(code as i32).to_string()
    };
    format!("Kill switch WFP: {op}: 0x{code:08X} ({detail})")
}
