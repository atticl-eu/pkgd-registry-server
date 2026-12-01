use axum::{
    http::StatusCode,
    response::{Html, IntoResponse, Response},
};
use tracing::error;

#[allow(dead_code)]
pub enum AppError {
    NotFound,
    Unauthorized,
    Forbidden(String),
    InternalError(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, title, message) = match &self {
            AppError::NotFound => (
                StatusCode::NOT_FOUND,
                "404 Not Found",
                "The package or file you are looking for does not exist.".to_string(),
            ),
            AppError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "401 Unauthorized",
                "Authentication is required to access this resource.".to_string(),
            ),
            AppError::Forbidden(msg) => (
                StatusCode::FORBIDDEN,
                "403 Forbidden",
                msg.clone(),
            ),
            AppError::InternalError(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "500 Server Error",
                "Something went wrong on our end while processing this request.".to_string(),
            ),
        };

        if let AppError::InternalError(ref err) = self {
            error!("Server Error: {}", err);
        }

        let escape_html = |s: &str| -> String {
            s.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&#39;")
        };

        let safe_title = escape_html(title);
        let safe_message = escape_html(&message);

        let body = format!(
            r#"<!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <meta name="robots" content="noindex, nofollow">
                <title>{} | pkgd Registry</title>
                <style>
                    body {{ font-family: 'Poppins', sans-serif; background: #000; color: #fff; text-align: center; padding-top: 100px; }}
                    h1 {{ color: #8F5BFD; font-size: 3rem; margin-bottom: 10px; }}
                    a {{ color: #8F5BFD; text-decoration: none; }}
                </style>
            </head>
            <body>
                <h1>{}</h1>
                <p style="color: #A0A0A0;">{}</p>
                <p><a href="/">← Back to search</a></p>
            </body>
            </html>"#,
            safe_title, safe_title, safe_message
        );

        (status, Html(body)).into_response()
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::NotFound => AppError::NotFound,
            _ => AppError::InternalError(err.to_string()),
        }
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        AppError::InternalError(format!("Failed to parse JSON: {}", err))
    }
}

impl From<tera::Error> for AppError {
    fn from(err: tera::Error) -> Self {
        use std::error::Error as _;
        let mut msg = format!("Template error: {}", err);
        let mut source = err.source();
        while let Some(cause) = source {
            msg.push_str(&format!(": {}", cause));
            source = cause.source();
        }
        AppError::InternalError(msg)
    }
}
