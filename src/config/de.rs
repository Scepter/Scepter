//! 各字段共用的读法：带单位的数、可以写成单个值的列表、不接受 null 的可选项。

use std::time::Duration;

use anyhow::Context;
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer};

pub(super) fn present_duration<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Duration>, D::Error> {
    duration(deserializer).map(Some)
}

pub(super) fn present_size<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<usize>, D::Error> {
    size(deserializer).map(Some)
}

/// 时长写成 `30s`、`5m`、`1h`。
pub(super) fn duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    with_unit(&text, &[("s", 1), ("m", 60), ("h", 60 * 60)])
        .map(Duration::from_secs)
        .ok_or_else(|| D::Error::custom(format!("时长 `{text}` 要写成 30s、5m、1h 这样")))
}

pub(super) fn present_bandwidth<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    // 不加单位的数字也读进来，报出和写错单位一样的错误（而不是"要字符串"）
    let text = match serde_yaml_ng::Value::deserialize(d)? {
        serde_yaml_ng::Value::String(text) => text,
        serde_yaml_ng::Value::Number(n) => n.to_string(),
        _ => return Err(D::Error::custom("带宽要写成 50 mbps、1 gbps 这样")),
    };
    parse_bandwidth(&text).map(Some).map_err(D::Error::custom)
}

/// 带宽写成 `50 mbps`、`1gbps`（比特每秒，十进制：1 mbps = 1 000 000 bit/s，单位不分大小写，数字和单位之间可以有空格），
/// 换算成字节每秒。不认没有单位的数字：分不清是比特还是字节。
pub fn parse_bandwidth(text: &str) -> anyhow::Result<u64> {
    let lower = text.trim().to_ascii_lowercase();
    let split = lower
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(lower.len());
    let (number, unit) = lower.split_at(split);
    let scale: u64 = match unit.trim() {
        "bps" => 1,
        "kbps" => 1_000,
        "mbps" => 1_000_000,
        "gbps" => 1_000_000_000,
        "tbps" => 1_000_000_000_000,
        _ => anyhow::bail!(
            "带宽 `{text}` 要写成 50 mbps、1 gbps 这样（bps、kbps、mbps、gbps、tbps，比特每秒）"
        ),
    };
    let bits = number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .with_context(|| format!("带宽 `{text}` 不是合法的数字"))?;
    let bytes = bits / 8;
    if bits > 0 && bytes == 0 {
        anyhow::bail!("带宽 `{text}` 太小（不到 1 字节每秒）");
    }
    Ok(bytes)
}

/// 大小写成 `512KiB`、`8MiB`、`1GiB`。
pub(super) fn size<'de, D: Deserializer<'de>>(deserializer: D) -> Result<usize, D::Error> {
    let text = String::deserialize(deserializer)?;
    with_unit(
        &text,
        &[("KiB", 1 << 10), ("MiB", 1 << 20), ("GiB", 1 << 30)],
    )
    .and_then(|n| usize::try_from(n).ok())
    .ok_or_else(|| D::Error::custom(format!("大小 `{text}` 要写成 512KiB、8MiB 这样")))
}

/// 可以写到毫秒的时长：`50ms`、`5s`、`5m`、`1h`。
pub(super) fn duration_ms<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    with_unit(
        &text,
        &[
            ("ms", 1),
            ("s", 1000),
            ("m", 60 * 1000),
            ("h", 60 * 60 * 1000),
        ],
    )
    .map(Duration::from_millis)
    .ok_or_else(|| D::Error::custom(format!("时长 `{text}` 要写成 50ms、5s、5m、1h 这样")))
}

pub(super) fn opt_duration_ms<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Duration>, D::Error> {
    duration_ms(deserializer).map(Some)
}

/// "数字 + 单位"换算成最小单位。单位不认识、数字不合法或者溢出时返回 None。
pub(super) fn with_unit(text: &str, units: &[(&str, u64)]) -> Option<u64> {
    units.iter().find_map(|&(unit, scale)| {
        text.strip_suffix(unit)?
            .parse::<u64>()
            .ok()?
            .checked_mul(scale)
    })
}

/// 匹配条件既可以写一个值，也可以写列表。
/// 先读成 YAML 值再分情况转换，这样写错时的报错能指出具体是哪个值不对。
pub(super) fn one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let value = serde_yaml_ng::Value::deserialize(deserializer)?;
    if value.is_sequence() {
        serde_yaml_ng::from_value(value).map_err(D::Error::custom)
    } else {
        serde_yaml_ng::from_value(value)
            .map(|one| vec![one])
            .map_err(D::Error::custom)
    }
}

/// 设置块（结构体）只能写成映射：带 `type` 标签的项里 serde 按字段顺序也接受序列（`tls: [false]` 会被当成
/// `enabled: false`），绕过"按名字写字段"的规则。直接写在映射里的结构体字段不用它（serde_yaml 自己就拒绝序列）。
pub(super) fn mapping<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let value = serde_yaml_ng::Value::deserialize(deserializer)?;
    if !value.is_mapping() {
        return Err(D::Error::custom("要写成映射（{ 字段: 值 }）"));
    }
    serde_yaml_ng::from_value(value).map_err(D::Error::custom)
}

/// 可以不写的设置块，同 [`mapping`]。
pub(super) fn present_map<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    mapping(deserializer).map(Some)
}

/// 可以不写的"一个值或非空列表"。
pub(super) fn present_list<'de, D, T>(deserializer: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    one_or_more(deserializer).map(Some)
}

/// 同 [`one_or_many`]，但写出来的列表不能是空的。条件里"没写"是不限制，`[]` 容易被当成"谁都不行"，
/// 反过来又会意外扩大匹配范围；不要这一项就别写。配置里所有"一个值或列表"的字段都用它。
pub(super) fn one_or_more<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let list = one_or_many(deserializer)?;
    if list.is_empty() {
        return Err(D::Error::custom("不能是空列表（不限制就不写这个字段）"));
    }
    Ok(list)
}
