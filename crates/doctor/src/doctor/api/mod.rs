use super::Section;

const S: Section = Section::Api;

mod arr;
mod dashboard;
mod http;
mod qbit_cooldown;
mod qbit_diagnosis;
mod qbit_identity;
mod qbit_outcome;
mod qbit_target;

pub use self::arr::{
    arr_outcome, arr_outcome_at, arr_services, arr_target, ArrService, ArrTarget, ARR,
};
pub use self::dashboard::{dashboard, dashboard_outcome};
pub use self::http::{http_get, http_post_form, http_probe, HttpProbe, HttpResponse};
pub use self::qbit_cooldown::{
    qbit_cooldown_in_state, qbit_state_with_doctor_record, qbit_verify_bases, QbitCooldown,
    QbitCooldownKind,
};
pub use self::qbit_diagnosis::{qbit, qbit_with_local_config};
pub use self::qbit_identity::{
    is_qbit_banned_body, is_qbit_login_page, is_qbit_version, qbit_conf_hints,
    qbit_credentials, qbit_identity_proven, qbit_login_verdict, reset_qbit_login_verdict,
    set_qbit_login_verdict, QbitLoginVerdict, QBIT_BAN_FIX,
};
pub use self::qbit_outcome::{
    qbit_diagnosis_outcome, qbit_diagnosis_outcome_with_login, qbit_outcome, qbit_outcome_for,
    qbit_outcome_with_login,
};
pub use self::qbit_target::{
    authority, ip_is_own, is_private_or_local_ip, is_qbit_this_machine_candidate,
    is_this_machine, no_proxy_value, proxy_bypasses_host, proxy_env_present, proxy_env_set,
    qbit_target, qbit_target_with_probes, QbitTarget, QBIT_WEBUI_PORT,
};
