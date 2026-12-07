//! Decodificador de DATA: busca el final `<CRLF>.<CRLF>`, quita el relleno de puntos y detecta CR o LF
//! sueltos. Solo `<CRLF>.<CRLF>` termina el mensaje (defensa contra "SMTP smuggling").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    /// Principio de línea (después de CRLF).
    LineStart,
    /// En medio de una línea.
    InLine,
    /// Vimos CR, esperamos LF.
    Cr,
    /// Línea que empieza con punto.
    Dot,
    /// Vimos `.` + CR al principio de línea.
    DotCr,
}

#[derive(Debug)]
pub struct DataDecoder {
    st: St,
    out: Vec<u8>,
    max: usize,
    exceeded: bool,
    bare: bool,
    done: bool,
}

impl DataDecoder {
    pub fn new(max: usize) -> Self {
        DataDecoder {
            st: St::LineStart,
            out: Vec::new(),
            max,
            exceeded: false,
            bare: false,
            done: false,
        }
    }

    fn push(&mut self, b: &[u8]) {
        if self.exceeded {
            return;
        }
        if self.out.len() + b.len() > self.max {
            self.exceeded = true;
            self.out = Vec::new();
            return;
        }
        self.out.extend_from_slice(b);
    }

    /// Byte normal dentro de una línea.
    fn in_line(&mut self, b: u8) {
        match b {
            b'\r' => self.st = St::Cr,
            b'\n' => {
                // LF suelto: se guarda como CRLF (igual que hace Postfix con `normalize`), pero el punto
                // que siga NO es especial: solo `<CRLF>.<CRLF>` termina el mensaje.
                self.bare = true;
                self.push(b"\r\n");
                self.st = St::InLine;
            }
            _ => {
                self.push(&[b]);
                self.st = St::InLine;
            }
        }
    }

    /// Consume bytes; devuelve cuántos usó (se detiene justo después del final).
    pub fn feed(&mut self, input: &[u8]) -> usize {
        for (i, &b) in input.iter().enumerate() {
            if self.done {
                return i;
            }
            match self.st {
                St::LineStart => match b {
                    b'.' => self.st = St::Dot,
                    _ => self.in_line(b),
                },
                St::InLine => self.in_line(b),
                St::Cr => {
                    if b == b'\n' {
                        self.push(b"\r\n");
                        self.st = St::LineStart;
                    } else {
                        self.bare = true;
                        self.push(b"\r");
                        self.in_line(b);
                    }
                }
                St::Dot => match b {
                    b'\r' => self.st = St::DotCr,
                    // Punto de relleno: se quita y la línea sigue.
                    _ => self.in_line(b),
                },
                St::DotCr => {
                    if b == b'\n' {
                        self.done = true;
                        return i + 1;
                    }
                    self.bare = true;
                    self.push(b"\r");
                    self.in_line(b);
                }
            }
        }
        input.len()
    }
    pub fn is_done(&self) -> bool {
        self.done
    }
    /// Pasó del tamaño máximo (se siguió leyendo hasta el final sin guardar).
    pub fn exceeded(&self) -> bool {
        self.exceeded
    }
    /// Hubo un CR o un LF sueltos.
    pub fn bare_line_ending(&self) -> bool {
        self.bare
    }
    pub fn into_message(self) -> Vec<u8> {
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(chunks: &[&[u8]], max: usize) -> (DataDecoder, usize) {
        let mut d = DataDecoder::new(max);
        let mut used = 0;
        for c in chunks {
            used += d.feed(c);
            if d.is_done() {
                break;
            }
        }
        (d, used)
    }

    #[test]
    fn simple_message_and_terminator() {
        let (d, used) = decode(&[b"Subject: a\r\n\r\nhola\r\n.\r\nQUIT\r\n"], 1000);
        assert!(d.is_done());
        assert_eq!(used, 23);
        assert!(!d.bare_line_ending());
        assert_eq!(d.into_message(), b"Subject: a\r\n\r\nhola\r\n");
    }

    #[test]
    fn empty_message() {
        let (d, used) = decode(&[b".\r\n"], 1000);
        assert!(d.is_done());
        assert_eq!(used, 3);
        assert_eq!(d.into_message(), b"");
    }

    #[test]
    fn dot_stuffing_is_removed() {
        let (d, _) = decode(&[b"..linea con punto\r\n...\r\n.\r\n"], 1000);
        assert_eq!(d.into_message(), b".linea con punto\r\n..\r\n");
    }

    #[test]
    fn terminator_split_across_chunks() {
        let (d, _) = decode(&[b"hola\r", b"\n", b".", b"\r", b"\nresto"], 1000);
        assert!(d.is_done());
        assert_eq!(d.into_message(), b"hola\r\n");
    }

    #[test]
    fn bare_lf_dot_does_not_terminate_smuggling() {
        let (d, _) = decode(&[b"hola\n.\nMAIL FROM:<x@y>\r\n", b"fin\r\n.\r\n"], 1000);
        assert!(d.is_done());
        assert!(d.bare_line_ending());
        assert_eq!(d.into_message(), b"hola\r\n.\r\nMAIL FROM:<x@y>\r\nfin\r\n");
        let (d, _) = decode(&[b"hola\n.\r\nMAIL FROM:<x@y>\r\n.\r\n"], 1000);
        assert!(d.bare_line_ending());
        assert!(String::from_utf8_lossy(&d.into_message()).contains("MAIL FROM"));
        let (d, _) = decode(&[b"hola\r\n.\nRCPT\r\n.\r\n"], 1000);
        assert!(d.bare_line_ending());
    }

    #[test]
    fn bare_cr_is_detected() {
        let (d, _) = decode(&[b"a\rb\r\n.\r\n"], 1000);
        assert!(d.bare_line_ending());
    }

    #[test]
    fn oversize_is_flagged_but_read_to_the_end() {
        let (d, used) = decode(&[b"0123456789\r\n0123456789\r\n.\r\nX"], 15);
        assert!(d.is_done());
        assert!(d.exceeded());
        assert_eq!(used, 27);
    }
}
