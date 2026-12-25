//! Task Management API library.
//!
//! The library crate exposes the application modules so that both the
//! binary (`src/main.rs`) and integration tests (`tests/`) can use them.

pub mod auth;
pub mod config;
pub mod db;
pub mod dto;
pub mod errors;
pub mod handlers;
pub mod middleware;
pub mod models;
pub mod repositories;
pub mod routes;
pub mod services;
pub mod state;
pub mod utils;
pub mod validation;
