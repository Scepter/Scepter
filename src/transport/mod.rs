//! 传输层：叠在任意字节流（[`Stream`](crate::dial::Stream)）上的 TLS、WebSocket 和 gRPC，
//! 代理协议再跑在它们上面。和协议无关，trojan、以后的 vless 等都共用。

pub mod grpc;
pub mod quic;
pub mod tls;
pub mod tls_config;
pub mod ws;
