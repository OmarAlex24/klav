//! Compact terminal QR rendering (ADR 0029 §9): two rows of modules in one
//! row of half-block characters, with the four-module quiet zone a scanner
//! needs. A mode-A offer is 37 modules wide, so this is 23 rows.

#[cfg(feature = "qr")]
use crate::error::CliError;
use crate::error::CliResult;
#[cfg(feature = "qr")]
use crate::output;

#[cfg(feature = "qr")]
pub(crate) fn print(text: &str) -> CliResult<()> {
    use qrcode::QrCode;
    use qrcode::types::Color;
    let qr = QrCode::new(text.as_bytes())
        .map_err(|e| CliError::Other(format!("cannot render the QR code: {e}")))?;
    let width = qr.width();
    let colors = qr.to_colors();
    let dark = |x: isize, y: isize| {
        x >= 0
            && y >= 0
            && x < width as isize
            && y < width as isize
            && colors[y as usize * width + x as usize] == Color::Dark
    };
    // Four quiet modules on every side. The negative coordinates are those
    // margins; stepping by two packs them into the same half-block rows.
    for y in (-4..width as isize + 4).step_by(2) {
        let mut row = String::new();
        for x in -4..width as isize + 4 {
            row.push(match (dark(x, y), dark(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        output::line(&row);
    }
    Ok(())
}

#[cfg(not(feature = "qr"))]
pub(crate) fn print(_text: &str) -> CliResult<()> {
    Ok(())
}
