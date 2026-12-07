use axum::{
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    Json,
};
use tracing::error;

#[allow(dead_code)]
pub enum ApiError {
    NotFound(String),
    Unauthorized(String),
    Forbidden(String),
    BadRequest(String),
    InternalError(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            ApiError::NotFound(msg) => (StatusCode::NOT_FOUND, msg.clone()),
            ApiError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg.clone()),
            ApiError::Forbidden(msg) => (StatusCode::FORBIDDEN, msg.clone()),
            ApiError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg.clone()),
            ApiError::InternalError(err) => {
                error!("API Server Error: {}", err);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal server error".to_string(),
                )
            }
        };

        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}

impl From<std::io::Error> for ApiError {
    fn from(err: std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::NotFound => ApiError::NotFound("Resource not found.".to_string()),
            _ => ApiError::InternalError(err.to_string()),
        }
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(err: serde_json::Error) -> Self {
        ApiError::InternalError(format!("Failed to parse JSON: {}", err))
    }
}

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
    <title>{title} | pkgd Registry</title>
    <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@400;600&display=swap" rel="stylesheet">
    <style>
        :root {{
            --atticl-purple: #8F5BFD;
            --atticl-black: #000000;
            --atticl-gray: #121212;
            --atticl-border: #333333;
            --atticl-white: #FFFFFF;
            --atticl-text-muted: #A0A0A0;
        }}
        * {{ box-sizing: border-box; }}
        body {{
            font-family: 'Poppins', sans-serif;
            background: var(--atticl-black);
            color: var(--atticl-white);
            margin: 0 auto;
            max-width: 800px;
            padding: 20px;
            -webkit-font-smoothing: antialiased;
        }}
        nav {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 16px 0 24px 0;
            border-bottom: 1px solid var(--atticl-border);
            margin-bottom: 48px;
        }}
        .logo {{
            font-size: 1.35rem;
            font-weight: 600;
            color: var(--atticl-purple);
            text-decoration: none;
        }}
        .card {{
            background: var(--atticl-gray);
            border: 1px solid var(--atticl-border);
            border-radius: 10px;
            padding: 48px 32px;
            text-align: center;
        }}
        h1 {{ color: var(--atticl-purple); font-size: 2.4rem; margin: 0 0 12px 0; }}
        p.msg {{ color: var(--atticl-text-muted); margin: 0 0 28px 0; line-height: 1.6; }}
        .btn {{
            display: inline-block;
            background: var(--atticl-purple);
            color: var(--atticl-white);
            text-decoration: none;
            font-weight: 600;
            padding: 10px 20px;
            border-radius: 6px;
        }}
        .btn:hover {{ opacity: 0.9; }}
        a:focus-visible {{ outline: 2px solid var(--atticl-purple); outline-offset: 2px; border-radius: 4px; }}
    </style>
</head>
<body>
    <nav>
        <a href="/" class="logo">pkgd Registry</a>
    </nav>
    <main class="card" role="alert">
        <h1>{title}</h1>
        <p class="msg">{message}</p>
        <a href="/" class="btn">&larr; Back to Registry</a>
    </main>
</body>
</html>"#,
            title = safe_title,
            message = safe_message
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
