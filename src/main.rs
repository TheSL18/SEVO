use anyhow::{Context, Result};
use clap::Parser;
use colored::*;
use prettytable::{Cell, Row, Table};
use regex::Regex;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use tokio::time::sleep;
use trust_dns_resolver::config::*;
use trust_dns_resolver::TokioAsyncResolver;

const VERSION: &str = "2.1.0";

#[derive(Debug, Clone)]
struct SecurityAnalysis {
    score: i32,
    features: Vec<String>,
    vulnerabilities: Vec<String>,
    spf_strict: bool,
    dmarc_enforced: bool,
    spoofable: bool,
}

impl SecurityAnalysis {
    fn new() -> Self {
        Self {
            score: 0,
            features: Vec::new(),
            vulnerabilities: Vec::new(),
            spf_strict: false,
            dmarc_enforced: false,
            spoofable: false,
        }
    }
}

struct EmailValidator {
    verbose: bool,
    stealth: bool,
    delay: u64,
}

impl EmailValidator {
    fn new(verbose: bool, stealth: bool, delay: u64) -> Self {
        Self {
            verbose,
            stealth,
            delay,
        }
    }

    fn show_banner() {
        let banner = r#"
    ███████╗███╗   ███╗ █████╗ ██╗██╗      ██████╗ ███████╗██╗███╗   ██╗████████╗
    ██╔════╝████╗ ████║██╔══██╗██║██║     ██╔═══██╗██╔════╝██║████╗  ██║╚══██╔══╝
    █████╗  ██╔████╔██║███████║██║██║     ██║   ██║███████╗██║██╔██╗ ██║   ██║
    ██╔══╝  ██║╚██╔╝██║██╔══██║██║██║     ██║   ██║╚════██║██║██║╚██╗██║   ██║
    ███████╗██║ ╚═╝ ██║██║  ██║██║███████╗╚██████╔╝███████║██║██║ ╚████║   ██║
    ╚══════╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝╚══════╝ ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝
        "#;
        println!("{}", banner.cyan());
        println!(" {} {}", "Email OSINT Validator v".cyan(), VERSION.cyan());
        println!(
            " {}",
            "Desarrollado por: Kevin Muñoz (MrHacker|TheSL18)".blue()
        );
        println!(
            " {}\n",
            "Uso ético - Solo para investigación autorizada".yellow()
        );
    }

    async fn analyze_mx_security(&self, domain: &str) -> Result<SecurityAnalysis> {
        let mut analysis = SecurityAnalysis::new();
        let mut spf_strength = 0;
        let mut dmarc_strength = 0;

        let resolver = TokioAsyncResolver::tokio(
            ResolverConfig::default(),
            ResolverOpts::default(),
        );

        // Verificar SPF
        match resolver.txt_lookup(domain).await {
            Ok(records) => {
                let spf_record = records
                    .iter()
                    .find(|r| {
                        r.to_string().contains("v=spf1")
                    })
                    .map(|r| r.to_string());

                if let Some(spf) = spf_record {
                    analysis.features.push("SPF".to_string());
                    analysis.score += 20;

                    // Analizar mecanismos SPF
                    let mechanisms_re =
                        Regex::new(r"[\+\-\~\?]?(ip4|ip6|a|mx|ptr|exists|include|all)[:\/]?[^\s]*")
                            .unwrap();
                    let mechanisms: Vec<_> = mechanisms_re
                        .find_iter(&spf)
                        .map(|m| m.as_str().to_string())
                        .collect();

                    if spf.contains("-all") {
                        analysis.features.push("SPF_STRICT".to_string());
                        analysis.spf_strict = true;
                        spf_strength = 3;
                        analysis.score += 15;
                    } else if spf.contains("~all") {
                        analysis.features.push("SPF_SOFT_FAIL".to_string());
                        analysis
                            .vulnerabilities
                            .push("SPF no es estricto (usa ~all)".to_string());
                        spf_strength = 2;
                        analysis.score += 10;
                    } else if spf.contains("?all") {
                        analysis
                            .vulnerabilities
                            .push("SPF en modo neutral".to_string());
                        spf_strength = 1;
                        analysis.score += 5;
                    } else if spf.contains("+all") {
                        analysis
                            .vulnerabilities
                            .push("SPF permite cualquier remitente".to_string());
                        spf_strength = 0;
                        analysis.spoofable = true;
                    }

                    if mechanisms.len() < 2 {
                        analysis
                            .vulnerabilities
                            .push("SPF: Pocas reglas definidas".to_string());
                    }
                    if spf.contains("ptr") {
                        analysis
                            .vulnerabilities
                            .push("SPF: Uso de mecanismo PTR (no recomendado)".to_string());
                    }
                    if mechanisms.iter().any(|m| m.starts_with('+')) {
                        analysis
                            .vulnerabilities
                            .push("SPF: Uso de modificador '+' explícito (riesgo de spoofing)".to_string());
                        analysis.spoofable = true;
                    }
                } else {
                    analysis
                        .vulnerabilities
                        .push("No se encontró registro SPF".to_string());
                    analysis.spoofable = true;
                }
            }
            Err(e) => {
                analysis
                    .vulnerabilities
                    .push(format!("Error al verificar SPF: {}", e));
            }
        }

        // Verificar DMARC
        let dmarc_domain = format!("_dmarc.{}", domain);
        match resolver.txt_lookup(&dmarc_domain).await {
            Ok(records) => {
                let dmarc_record = records
                    .iter()
                    .find(|r| r.to_string().contains("v=DMARC1"))
                    .map(|r| r.to_string());

                if let Some(dmarc) = dmarc_record {
                    analysis.features.push("DMARC".to_string());
                    analysis.score += 20;

                    // Analizar política DMARC
                    let policy_re = Regex::new(r"p=(reject|quarantine|none)").unwrap();
                    let pct_re = Regex::new(r"pct=(\d+)").unwrap();
                    let rua_re = Regex::new(r"rua=([^\s;]+)").unwrap();
                    let ruf_re = Regex::new(r"ruf=([^\s;]+)").unwrap();

                    if let Some(caps) = policy_re.captures(&dmarc) {
                        match &caps[1] {
                            "reject" => {
                                analysis.features.push("DMARC_ENFORCED".to_string());
                                analysis.dmarc_enforced = true;
                                dmarc_strength = 3;
                                analysis.score += 15;
                            }
                            "quarantine" => {
                                analysis.features.push("DMARC_QUARANTINE".to_string());
                                dmarc_strength = 2;
                                analysis.score += 10;
                            }
                            "none" => {
                                analysis
                                    .vulnerabilities
                                    .push("DMARC en modo monitoreo".to_string());
                                dmarc_strength = 1;
                                analysis.score += 5;
                            }
                            _ => {}
                        }
                    }

                    if let Some(caps) = pct_re.captures(&dmarc) {
                        if let Ok(pct) = caps[1].parse::<i32>() {
                            if pct < 100 {
                                analysis
                                    .vulnerabilities
                                    .push("DMARC: No aplicado al 100% de los mensajes".to_string());
                                analysis.spoofable = true;
                            }
                        }
                    } else {
                        analysis
                            .vulnerabilities
                            .push("DMARC: No aplicado al 100% de los mensajes".to_string());
                        analysis.spoofable = true;
                    }

                    if !rua_re.is_match(&dmarc) && !ruf_re.is_match(&dmarc) {
                        analysis
                            .vulnerabilities
                            .push("DMARC: Sin configuración de reportes".to_string());
                    }

                    let alignment_re = Regex::new(r"(adkim|aspf)=s").unwrap();
                    if !alignment_re.is_match(&dmarc) {
                        analysis
                            .vulnerabilities
                            .push("DMARC: Modo de alineación relajado".to_string());
                    }
                } else {
                    analysis
                        .vulnerabilities
                        .push("No se encontró registro DMARC".to_string());
                    analysis.spoofable = true;
                }
            }
            Err(e) => {
                analysis
                    .vulnerabilities
                    .push(format!("Error al verificar DMARC: {}", e));
            }
        }

        // Verificar DKIM
        let dkim_selectors = vec![
            "default", "google", "mail", "email", "key1", "selector1", "selector2",
        ];
        let mut dkim_found = false;

        for selector in dkim_selectors {
            let dkim_domain = format!("{}._domainkey.{}", selector, domain);
            if resolver.txt_lookup(&dkim_domain).await.is_ok() {
                analysis.features.push("DKIM".to_string());
                analysis.score += 15;
                dkim_found = true;
                break;
            }
        }

        if !dkim_found {
            analysis
                .vulnerabilities
                .push("No se encontró registro DKIM".to_string());
        }

        // Evaluación final de riesgo de spoofing
        if spf_strength < 2 || dmarc_strength < 2 {
            analysis.spoofable = true;
        }

        if analysis.vulnerabilities.len() > 3 {
            analysis.spoofable = true;
        }

        // Verificar PTR
        match resolver.lookup_ip(domain).await {
            Ok(lookup) => {
                if let Some(ip) = lookup.iter().next() {
                    match resolver.reverse_lookup(ip).await {
                        Ok(names) => {
                            let has_valid_ptr = names.iter().any(|name| {
                                name.to_string().to_lowercase().contains(domain)
                            });
                            if !has_valid_ptr {
                                analysis
                                    .vulnerabilities
                                    .push("Falta de registro PTR válido".to_string());
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
            Err(_) => {}
        }

        analysis.score = analysis.score.min(100);
        Ok(analysis)
    }

    fn fingerprint_server(&self, response: &str) -> Option<String> {
        let re = Regex::new(r"(?m)^220.*$").unwrap();
        let server_info = re.find(response)?.as_str().to_lowercase();

        if server_info.contains("mx.google.com") || server_info.contains("gmail-smtp") {
            Some("Google Mail Infrastructure".to_string())
        } else if server_info.contains("microsoft") {
            Some("Microsoft Exchange/Office 365".to_string())
        } else if server_info.contains("postfix") {
            Some("Postfix".to_string())
        } else if server_info.contains("exim") {
            Some("Exim".to_string())
        } else if server_info.contains("sendmail") {
            Some("Sendmail".to_string())
        } else if server_info.contains("zimbra") {
            Some("Zimbra".to_string())
        } else {
            Some("Servidor Desconocido".to_string())
        }
    }

    async fn validate_email(&self, email: &str) -> Result<bool> {
        // Validar sintaxis
        let email_re = Regex::new(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$").unwrap();
        if !email_re.is_match(email) {
            println!("{}", "❌ Formato de correo inválido".red());
            return Ok(false);
        }

        println!("{}", "✓ La sintaxis del correo es correcta".green());

        let domain = email.split('@').nth(1).context("Invalid email format")?;

        let resolver = TokioAsyncResolver::tokio(
            ResolverConfig::default(),
            ResolverOpts::default(),
        );

        // Buscar registros MX
        println!("{}", "🔍 Buscando registros MX...".cyan());
        let mx_lookup = resolver
            .mx_lookup(domain)
            .await
            .context("No se encontraron registros MX")?;

        let mut mx_records: Vec<(u16, String)> = mx_lookup
            .iter()
            .map(|mx| (mx.preference(), mx.exchange().to_string().trim_end_matches('.').to_string()))
            .collect();

        if mx_records.is_empty() {
            println!("{}", format!("❌ No se encontraron registros MX para {}", domain).red());
            return Ok(false);
        }

        mx_records.sort_by_key(|k| k.0);

        for (preference, server) in &mx_records {
            println!(
                "{}",
                format!("✓ MX record encontrado: {} (Prioridad {})", server, preference).green()
            );
        }

        // Análisis de seguridad si verbose está activado
        if self.verbose {
            let security_analysis = self.analyze_mx_security(domain).await?;
            self.display_security_analysis(domain, &security_analysis);
        }

        let primary_mx = &mx_records[0].1;

        if self.stealth {
            sleep(Duration::from_secs(self.delay)).await;
        }

        println!("{}", format!("⏳ Iniciando diálogo con {}", primary_mx).cyan());

        // Conectar al servidor SMTP
        match TcpStream::connect(format!("{}:25", primary_mx)) {
            Ok(mut stream) => {
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .ok();
                stream
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .ok();

                let mut buffer = vec![0u8; 1024];
                let n = stream.read(&mut buffer)?;
                let response = String::from_utf8_lossy(&buffer[..n]);

                if self.verbose {
                    if let Some(server_type) = self.fingerprint_server(&response) {
                        println!("{}", format!("ℹ Servidor detectado: {}", server_type).blue());
                    }
                }

                let rcpt_cmd = format!("RCPT TO:<{}>\r\n", email);
                let commands = vec![
                    "HELO email-validator-osint.local\r\n",
                    "MAIL FROM:<validator@email-validator-osint.local>\r\n",
                    rcpt_cmd.as_str(),
                    "QUIT\r\n",
                ];

                for cmd in commands {
                    stream.write_all(cmd.as_bytes())?;
                    stream.flush()?;

                    let mut buffer = vec![0u8; 1024];
                    let n = stream.read(&mut buffer)?;
                    let response = String::from_utf8_lossy(&buffer[..n]);

                    if self.verbose {
                        println!("{}", format!("→ {}", cmd.trim()).cyan());
                        println!("{}", format!("← {}", response.trim()).cyan());
                    }

                    let code = &response[..3];
                    match code {
                        "550" => {
                            println!("{}", format!("❌ El correo {} no es válido", email).red());
                            return Ok(false);
                        }
                        "220" | "250" | "221" => {}
                        _ => {
                            println!(
                                "{}",
                                format!("⚠ Respuesta inesperada del servidor: {}", response.trim())
                                    .yellow()
                            );
                            return Ok(false);
                        }
                    }
                }

                println!("{}", format!("✓ El correo {} es válido", email).green());
                Ok(true)
            }
            Err(e) => {
                println!(
                    "{}",
                    format!("❌ Error al conectar con el servidor: {}", e).red()
                );
                Ok(false)
            }
        }
    }

    fn display_security_analysis(&self, domain: &str, analysis: &SecurityAnalysis) {
        let mut table = Table::new();
        table.set_titles(Row::new(vec![
            Cell::new(&format!("🔒 Análisis de Seguridad para {}", domain))
                .with_hspan(2)
                .style_spec("cbFg"),
        ]));

        table.add_row(Row::new(vec![
            Cell::new("Categoría").style_spec("Fc"),
            Cell::new("Detalle"),
        ]));

        table.add_row(Row::new(vec![
            Cell::new("📊 Puntuación de Seguridad"),
            Cell::new(&format!("{}/100", analysis.score)),
        ]));

        if !analysis.features.is_empty() {
            table.add_row(Row::new(vec![
                Cell::new("✅ Características de Seguridad"),
                Cell::new(&analysis.features.join("\n")),
            ]));
        }

        if !analysis.vulnerabilities.is_empty() {
            table.add_row(Row::new(vec![
                Cell::new("⚠️ Vulnerabilidades"),
                Cell::new(&analysis.vulnerabilities.join("\n")),
            ]));
        }

        let spf_status = if analysis.spf_strict { "✅" } else { "❌" };
        let dmarc_status = if analysis.dmarc_enforced { "✅" } else { "❌" };
        let spoofing_status = if analysis.spoofable { "⚠️ SÍ" } else { "✅ NO" };

        table.add_row(Row::new(vec![
            Cell::new("🎯 Estado de Protecciones"),
            Cell::new(&format!(
                "SPF Estricto: {}\nDMARC Enforced: {}\nSpoofing Posible: {}",
                spf_status, dmarc_status, spoofing_status
            )),
        ]));

        table.printstd();
    }
}

#[derive(Parser)]
#[command(name = "sevo")]
#[command(about = "Email OSINT Validator", long_about = None)]
#[command(version = VERSION)]
struct Cli {
    /// Email a validar
    email: String,

    /// Modo verbose
    #[arg(short, long)]
    verbose: bool,

    /// Modo sigiloso
    #[arg(short, long)]
    stealth: bool,

    /// Retraso entre consultas (segundos)
    #[arg(short, long, default_value = "0")]
    delay: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let validator = EmailValidator::new(cli.verbose, cli.stealth, cli.delay);
    EmailValidator::show_banner();

    let result = validator.validate_email(&cli.email).await?;

    std::process::exit(if result { 0 } else { 1 });
}
