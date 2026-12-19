//! 运行进程枚举解析（2.5.0 进程分流选择器）：纯解析器，守护负责执行
//! 系统命令（macOS `ps -axo comm=`、Windows `tasklist /FO CSV /NH`、
//! Linux `ps -eo comm=`），这里把输出解析成去重排序的进程名列表。
//! 枚举失败时守护降级为纯手动输入并在页面明说。

use std::collections::HashSet;

/// 归一进程名列表：取文件名部分、去空、大小写不敏感去重（保留首次形态）、
/// 按小写排序。路径分隔符两种都认（Windows 路径出现在 tasklist 之外时兜底）。
fn normalize_names<I: IntoIterator<Item = String>>(names: I) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for raw in names {
        let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim().to_string();
        if base.is_empty() {
            continue;
        }
        if seen.insert(base.to_ascii_lowercase()) {
            out.push(base);
        }
    }
    out.sort_by_key(|s| s.to_ascii_lowercase());
    out
}

/// 解析 `ps -axo comm=`（macOS，输出完整路径）/ `ps -eo comm=`（Linux，
/// 输出短名）输出：一行一个进程。
pub fn parse_ps_output(text: &str) -> Vec<String> {
    normalize_names(text.lines().map(|l| l.trim().to_string()))
}

/// 解析 `tasklist /FO CSV /NH` 输出：每行 `"Image Name","PID",...`，
/// 取第一列。带表头时跳过表头行（Image Name）。
pub fn parse_tasklist_csv(text: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // CSV 第一列：引号包裹，列内双引号转义为两个双引号
        let first = if let Some(rest) = line.strip_prefix('"') {
            let mut name = String::new();
            let mut chars = rest.chars().peekable();
            loop {
                match chars.next() {
                    Some('"') => {
                        if chars.peek() == Some(&'"') {
                            chars.next();
                            name.push('"');
                        } else {
                            break;
                        }
                    }
                    Some(c) => name.push(c),
                    None => break,
                }
            }
            name
        } else {
            line.split(',').next().unwrap_or("").trim().to_string()
        };
        if first.eq_ignore_ascii_case("Image Name") || first.is_empty() {
            continue;
        }
        names.push(first);
    }
    normalize_names(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps_macos_paths() {
        let text = "/sbin/launchd\n/usr/libexec/logd\n/Applications/WeChat.app/Contents/MacOS/WeChat\n/Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n/usr/bin/curl\n/usr/bin/curl\n\n";
        let names = parse_ps_output(text);
        assert_eq!(names, vec!["curl", "Google Chrome", "launchd", "logd", "WeChat"]);
    }

    #[test]
    fn ps_linux_short_names() {
        let text = "systemd\nsshd\nxray\nsing-box\nxray\n";
        assert_eq!(parse_ps_output(text), vec!["sing-box", "sshd", "systemd", "xray"]);
    }

    #[test]
    fn tasklist_csv_parse() {
        let text = "\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"\r\n\"WeChat.exe\",\"1234\",\"Console\",\"1\",\"100,000 K\"\r\n\"chrome.exe\",\"5678\",\"Console\",\"1\",\"200,000 K\"\r\n\"wechat.exe\",\"9999\",\"Console\",\"1\",\"50,000 K\"\r\n";
        let names = parse_tasklist_csv(text);
        assert_eq!(names, vec!["chrome.exe", "System Idle Process", "WeChat.exe"]);
        // 带表头时跳过
        let with_header = "\"Image Name\",\"PID\",\"Session Name\",\"Session#\",\"Mem Usage\"\n\"a.exe\",\"1\",\"Console\",\"1\",\"1 K\"\n";
        assert_eq!(parse_tasklist_csv(with_header), vec!["a.exe"]);
    }
}
