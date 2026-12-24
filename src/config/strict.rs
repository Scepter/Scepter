//! 解析前对整份 YAML 的检查，和字段无关。

use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

/// 解析前先整份过一遍，查两件和字段无关的事，错误带行列号：
/// - 不能有 `null`（`~`、空着）：写了却没生效比报错更难发现（比如 `detour: null` 悄悄变成本机直连），
///   必填的字符串还会被读成字面的 `"null"`。不要这一项就别写，要全匹配写 `match: {}`。
/// - 列表里不能直接套列表：配置里没有这种字段，而 serde 在带 `type` 标签的项里按字段顺序也接受序列
///   （`accept: [[]]` 会被读成什么都不限的准入）。
/// - 机密（[`SECRET_KEYS`]、`headers` 的值）只能是单个值：写成映射的话，里面的键会出现在错误的字段路径里。
#[derive(Clone, Copy, Default)]
pub(super) struct Strict {
    in_list: bool,
    /// 这是一个机密的值。
    secret: bool,
    /// 这是一个映射，它的值都是机密（WebSocket 的 `headers`）。
    secret_values: bool,
}

/// 值是机密的字段（[`Secret`]）。
const SECRET_KEYS: &[&str] = &[
    "password",
    "private-key",
    "pre-shared-key",
    "secret",
    "uuid",
];

impl Strict {
    /// serde_yaml 自己解析内置标签（`!!int x`）出错时，错误里带着原值（可能是口令）：这类错误只留字段路径和位置。
    pub(super) fn check(text: &str) -> anyhow::Result<()> {
        serde::de::DeserializeSeed::deserialize(
            Strict::default(),
            serde_yaml_ng::Deserializer::from_str(text),
        )
        .map_err(|e| {
            let msg = e.to_string();
            let Some(i) = ["invalid value:", "invalid type:"]
                .iter()
                .find_map(|kind| msg.find(kind))
            else {
                return anyhow::Error::new(e);
            };
            let at = e
                .location()
                .map(|l| format!(" at line {} column {}", l.line(), l.column()))
                .unwrap_or_default();
            anyhow::anyhow!("{}值的写法或类型不对，这里不显示它的值{at}", &msg[..i])
        })
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for Strict {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Strict {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("值、列表或映射")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    /// 超出 64 位的数字：配置里没有这么大的值；后面带 `type` 标签的项也缓存不了它，报错会带出原值（可能是口令）。
    fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<(), E> {
        Err(E::custom(
            "数字太大（要当字符串用就加引号），这里不显示它的值",
        ))
    }
    fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<(), E> {
        self.visit_i128(0)
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Err(E::custom("不能写成 null，不要这一项就别写"))
    }
    /// 显式的 YAML 标签（`!!int`、`!foo`）：配置里用不到。错误里不带值：可能是口令。
    fn visit_enum<A: serde::de::EnumAccess<'de>>(self, _: A) -> Result<(), A::Error> {
        Err(A::Error::custom(
            "不支持 YAML 标签（`!` 开头的类型标注），这里不显示它的值",
        ))
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<(), E> {
        self.visit_unit()
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        if self.secret {
            return Err(A::Error::custom(SECRET_NOT_SCALAR));
        }
        if self.in_list {
            return Err(A::Error::custom("列表里不能直接套列表"));
        }
        let item = Strict {
            in_list: true,
            ..Strict::default()
        };
        while seq.next_element_seed(item)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        if self.secret {
            return Err(A::Error::custom(SECRET_NOT_SCALAR));
        }
        while let Some(StrictKey(key)) = map.next_key()? {
            let key = key.as_deref();
            map.next_value_seed(Strict {
                in_list: false,
                secret: self.secret_values || key.is_some_and(|k| SECRET_KEYS.contains(&k)),
                secret_values: key == Some("headers"),
            })?;
        }
        Ok(())
    }
}

const SECRET_NOT_SCALAR: &str = "要写成字符串（数字等要加引号），这里不显示它的值";

/// 映射的键，是字符串时记下来（判断是不是机密字段）。别的标量照常放过，null 报错。
struct StrictKey(Option<String>);

impl<'de> Deserialize<'de> for StrictKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = StrictKey;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("字段名")
            }
            fn visit_str<E>(self, v: &str) -> Result<StrictKey, E> {
                Ok(StrictKey(Some(v.to_string())))
            }
            fn visit_bool<E>(self, _: bool) -> Result<StrictKey, E> {
                Ok(StrictKey(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<StrictKey, E> {
                Ok(StrictKey(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<StrictKey, E> {
                Ok(StrictKey(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<StrictKey, E> {
                Ok(StrictKey(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<StrictKey, E> {
                Err(E::custom("字段名不能是 null"))
            }
        }
        d.deserialize_any(Visitor)
    }
}
