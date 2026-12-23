//! Host port holder detection via /proc (read-only, never kills).
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Holder {
    pub(crate) comm: String,
    pub(crate) pid: Option<u32>,
    pub(crate) uid: Option<u32>,
    pub(crate) exe: Option<String>,
}
impl Holder {
    pub(crate) fn describe(&self) -> String {
        let mut s = self.comm.clone();
        if let Some(pid) = self.pid { s += &format!(" (pid {pid}"); 
            if let Some(uid)=self.uid { s+=&format!(", uid {uid}"); }
            if let Some(exe)=&self.exe { s+=&format!(", {exe}"); } s+=")"; }
        s
    }
}

fn parse_proc_net(text:&str, port:u16, udp:bool)->BTreeSet<String>{
    let mut inodes=BTreeSet::new();
    for line in text.lines().skip(1){
        let f:Vec<&str>=line.split_whitespace().collect();
        if f.len()<10 {continue;}
        let Some((_,p))=f[1].rsplit_once(':') else{continue};
        if u16::from_str_radix(p,16).ok()!=Some(port){continue;}
        if !udp && f[3]!="0A"{continue;} // LISTEN
        inodes.insert(f[9].to_string());
    } inodes
}
pub(crate) fn holder_for_port_in(proc_root:&Path, port:u16, udp:bool)->Option<Holder>{
    let files=if udp{["net/udp","net/udp6"]}else{["net/tcp","net/tcp6"]};
    let mut inodes=BTreeSet::new();
    for f in files{ if let Ok(t)=fs::read_to_string(proc_root.join(f)){inodes.extend(parse_proc_net(&t,port,udp));}}
    if inodes.is_empty(){return None;}
    // scan pids
    if let Ok(rd)=fs::read_dir(proc_root){
        for e in rd.flatten(){
            let name=e.file_name().to_string_lossy().to_string();
            let Ok(pid)=name.parse::<u32>() else{continue};
            let fd_dir=e.path().join("fd");
            let Ok(fds)=fs::read_dir(&fd_dir) else{continue};
            for fd in fds.flatten(){
                if let Ok(target)=fs::read_link(fd.path()){
                    let t=target.to_string_lossy();
                    if let Some(inode)=t.strip_prefix("socket:[").and_then(|s|s.strip_suffix(']')){
                        if inodes.contains(inode){
                            let comm=fs::read_to_string(e.path().join("comm")).map(|s|s.trim().to_string()).unwrap_or_else(|_|"unknown".into());
                            let exe=fs::read_link(e.path().join("exe")).ok().map(|p|p.to_string_lossy().to_string());
                            let uid=fs::read_to_string(e.path().join("status")).ok().and_then(|s|s.lines().find(|l|l.starts_with("Uid:")).and_then(|l|l.split_whitespace().nth(1)).and_then(|v|v.parse().ok()));
                            return Some(Holder{comm,pid:Some(pid),uid,exe});
                        }
                    }
                }
            }
        }
    }
    Some(Holder{comm:"another process (owner not visible; try `sudo ss -tlnp` for this port)".into(),pid:None,uid:None,exe:None})
}
pub(crate) fn holder_for_port(port:u16, udp:bool)->Option<Holder>{holder_for_port_in(Path::new("/proc"),port,udp)}
pub(crate) fn is_bind_conflict(detail:&str)->bool{
    let d=detail.to_ascii_lowercase();
    d.contains("address already in use")||d.contains("failed to bind host port")||(d.contains("bind")&&d.contains("already"))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn detects_socat_holder(){
        let dir=std::env::temp_dir().join(format!("nyams-proc-{}",std::process::id()));
        let _=fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("net")).unwrap(); fs::create_dir_all(dir.join("1234/fd")).unwrap();
        // 8096=1FA0, inode 999, state 0A
        fs::write(dir.join("net/tcp")," sl local rem st tx rx tr retr uid timeout inode\n 0: 00000000:1FA0 00000000:0000 0A 0 0 0 1000 0 999\n").unwrap();
        fs::write(dir.join("net/tcp6"),"header\n").unwrap();
        fs::write(dir.join("1234/comm"),"socat\n").unwrap();
        fs::write(dir.join("1234/status"),"Uid:\t1000\t1000\t1000\t1000\n").unwrap();
        #[cfg(unix)] std::os::unix::fs::symlink("socket:[999]",dir.join("1234/fd/3")).unwrap();
        let h=holder_for_port_in(&dir,8096,false).unwrap();
        assert_eq!(h.comm,"socat"); assert_eq!(h.pid,Some(1234));
        assert!(holder_for_port_in(&dir,9999,false).is_none());
        let _=fs::remove_dir_all(&dir);
    }
    #[test] fn bind_classifier(){assert!(is_bind_conflict("bind: address already in use"));assert!(!is_bind_conflict("image pull failed"));}
}
