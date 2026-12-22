//! MCP protocol vocabulary shared by the transport and the tools: the
//! JSON-RPC 2.0 envelope, the MCP payload types + tool names, and what a
//! request holds while it is in flight. No I/O — both layers import it, so
//! neither depends on the other for framing.

pub mod answer;
pub mod in_flight;
mod instructions;
pub mod jsonrpc;
mod limits;
pub mod protocol;
pub mod request_clock;
mod tool_list;
