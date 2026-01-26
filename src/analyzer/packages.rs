use std::collections::HashSet;
use lazy_static::lazy_static;

lazy_static! {
    pub static ref POPULAR_NPM: HashSet<&'static str> = [
        "react", "react-dom", "lodash", "request", "express", "moment", "axios", 
        "chalk", "commander", "debug", "fs-extra", "async", "bluebird", "inquirer",
        "jquery", "mkdirp", "body-parser", "glob", "yargs", "colors", "webpack",
        "typescript", "eslint", "babel-core", "vue", "angular", "rxjs", "tslib",
        "zone.js", "next", "gatsby", "jest", "mocha", "aws-sdk", "firebase",
        "dotenv", "cors", "uuid", "classnames", "prop-types"
    ].iter().cloned().collect();

    pub static ref POPULAR_PIP: HashSet<&'static str> = [
        "requests", "numpy", "pandas", "boto3", "matplotlib", "scikit-learn",
        "scipy", "flask", "django", "pillow", "beautifulsoup4", "urllib3",
        "six", "python-dateutil", "pyyaml", "certifi", "idna", "chardet",
        "typing-extensions", "awscli", "s3transfer", "botocore", "jmespath",
        "s3fs", "fsspec", "wrapt", "greenlet", "sqlalchemy"
    ].iter().cloned().collect();

    pub static ref POPULAR_CRATES: HashSet<&'static str> = [
        "serde", "serde_json", "tokio", "syn", "quote", "proc-macro2", "rand",
        "anyhow", "thiserror", "regex", "log", "chrono", "clap", "libc",
        "base64", "itertools", "lazy_static", "cfg-if", "bitflags", "url",
        "reqwest", "sha2", "md5", "hex", "uuid", "axum", "actix-web", "rocket"
    ].iter().cloned().collect();
}

pub fn check_typosquatting(package: &str, valid_packages: &HashSet<&str>) -> Option<String> {
    // Exact match is fine
    if valid_packages.contains(package) {
        return None;
    }

    // Check distance
    for valid in valid_packages {
        // Only check if length is similar (optimization)
        if (package.len() as i32 - valid.len() as i32).abs() > 2 {
            continue;
        }

        let distance = strsim::levenshtein(package, valid);
        
        // Threshold: 1 edit for short words, 2 for longer
        let threshold = if valid.len() < 5 { 1 } else { 2 };
        
        if distance > 0 && distance <= threshold {
            return Some(valid.to_string());
        }
    }

    None
}
