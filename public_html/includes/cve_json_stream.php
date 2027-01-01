<?php
/**
 * CveJsonStream — recorrido incremental de un JSON grande sin cargarlo entero.
 *
 * Pensado para las páginas de NVD API 2.0: el objeto raíz es pequeño, pero la
 * matriz `vulnerabilities` puede ocupar decenas de MB. Se lee el fichero por
 * bloques y se entrega cada elemento de la matriz ya decodificado, de modo que
 * en memoria solo vive un CVE cada vez.
 */

declare(strict_types=1);

final class CveJsonStream
{
    private const CHUNK = 65536;

    /** @var resource */
    private $fh;
    private string $buf = '';
    private int $len = 0;
    private int $pos = 0;
    private bool $eof = false;

    /** @param resource $fh */
    private function __construct($fh)
    {
        $this->fh = $fh;
    }

    private function fill(): void
    {
        if ($this->eof) {
            return;
        }
        $chunk = fread($this->fh, self::CHUNK);
        if ($chunk === false || $chunk === '') {
            $this->eof = true;
            $this->buf = '';
            $this->len = 0;
            $this->pos = 0;
            return;
        }
        $this->buf = $chunk;
        $this->len = strlen($chunk);
        $this->pos = 0;
    }

    private function peek(): ?string
    {
        if ($this->pos >= $this->len) {
            $this->fill();
            if ($this->len === 0) {
                return null;
            }
        }
        return $this->buf[$this->pos];
    }

    private function next(): ?string
    {
        $c = $this->peek();
        if ($c !== null) {
            $this->pos++;
        }
        return $c;
    }

    private function skipWs(): void
    {
        while (($c = $this->peek()) !== null) {
            if ($c === ' ' || $c === "\n" || $c === "\r" || $c === "\t") {
                $this->pos++;
                continue;
            }
            break;
        }
    }

    /** Lee una cadena JSON (el cursor está en la comilla inicial). */
    private function readString(): string
    {
        $raw = '';
        $c = $this->next();
        if ($c !== '"') {
            throw new RuntimeException('JSON inesperado: se esperaba una cadena.');
        }
        $raw .= '"';
        $escaped = false;
        while (($c = $this->next()) !== null) {
            $raw .= $c;
            if ($escaped) {
                $escaped = false;
                continue;
            }
            if ($c === '\\') {
                $escaped = true;
                continue;
            }
            if ($c === '"') {
                $decoded = json_decode($raw);
                return is_string($decoded) ? $decoded : '';
            }
        }
        throw new RuntimeException('JSON truncado dentro de una cadena.');
    }

    /**
     * Captura el JSON crudo de un valor completo (objeto, matriz, cadena o
     * primitivo) y deja el cursor tras él. No incluye la coma separadora.
     */
    private function readValueRaw(): string
    {
        $raw = '';
        $first = $this->peek();
        if ($first === null) {
            throw new RuntimeException('JSON truncado: valor vacío.');
        }
        if ($first === '{' || $first === '[') {
            $open = $first;
            $close = $first === '{' ? '}' : ']';
            $depth = 0;
            $inString = false;
            $escaped = false;
            while (($c = $this->next()) !== null) {
                $raw .= $c;
                if ($inString) {
                    if ($escaped) {
                        $escaped = false;
                    } elseif ($c === '\\') {
                        $escaped = true;
                    } elseif ($c === '"') {
                        $inString = false;
                    }
                    continue;
                }
                if ($c === '"') {
                    $inString = true;
                    continue;
                }
                if ($c === $open) {
                    $depth++;
                    continue;
                }
                if ($c === $close) {
                    $depth--;
                    if ($depth === 0) {
                        return $raw;
                    }
                }
            }
            throw new RuntimeException('JSON truncado dentro de un objeto o matriz.');
        }
        if ($first === '"') {
            // Se devuelve como JSON crudo (con comillas) para que el llamador
            // pueda decodificar todo con json_decode sin casos especiales.
            return (string)json_encode($this->readString(), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        }
        while (($c = $this->peek()) !== null) {
            if ($c === ',' || $c === '}' || $c === ']' || $c === ' ' || $c === "\n" || $c === "\r" || $c === "\t") {
                break;
            }
            $raw .= $this->next();
        }
        return $raw;
    }

    /**
     * Recorre el objeto raíz de $path y entrega cada elemento de la matriz
     * $arrayKey a $onItem (ya decodificado como array). Devuelve los campos
     * escalares del raíz (p. ej. totalResults, timestamp) y el nº de elementos.
     *
     * @return array{count:int,scalars:array<string,mixed>}
     */
    public static function items(string $path, string $arrayKey, callable $onItem): array
    {
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            throw new RuntimeException('No se pudo abrir el JSON descargado.');
        }
        $reader = new self($fh);
        $count = 0;
        $scalars = [];
        try {
            $reader->skipWs();
            // Saltar BOM UTF-8 si lo hubiera.
            if ($reader->peek() === "\xEF") {
                $reader->next(); $reader->next(); $reader->next();
                $reader->skipWs();
            }
            if ($reader->next() !== '{') {
                throw new RuntimeException('JSON no válido: se esperaba un objeto raíz.');
            }
            $reader->skipWs();
            while (true) {
                $c = $reader->peek();
                if ($c === null) {
                    throw new RuntimeException('JSON truncado en el objeto raíz.');
                }
                if ($c === '}') {
                    $reader->next();
                    break;
                }
                if ($c === ',') {
                    $reader->next();
                    $reader->skipWs();
                    continue;
                }
                if ($c !== '"') {
                    throw new RuntimeException('JSON no válido: se esperaba una clave.');
                }
                $key = $reader->readString();
                $reader->skipWs();
                if ($reader->next() !== ':') {
                    throw new RuntimeException('JSON no válido: falta «:».');
                }
                $reader->skipWs();
                if ($key === $arrayKey && $reader->peek() === '[') {
                    $reader->next(); // consume '['
                    while (true) {
                        $reader->skipWs();
                        $ch = $reader->peek();
                        if ($ch === null) {
                            throw new RuntimeException('JSON truncado en la matriz.');
                        }
                        if ($ch === ']') {
                            $reader->next();
                            break;
                        }
                        if ($ch === ',') {
                            $reader->next();
                            continue;
                        }
                        $raw = $reader->readValueRaw();
                        $decoded = json_decode($raw, true);
                        if (is_array($decoded)) {
                            $count++;
                            $onItem($decoded);
                        }
                        unset($raw, $decoded);
                    }
                    continue;
                }
                $raw = $reader->readValueRaw();
                $decoded = json_decode($raw, true);
                $scalars[$key] = $decoded;
                unset($raw, $decoded);
            }
        } finally {
            fclose($fh);
        }
        return ['count' => $count, 'scalars' => $scalars];
    }
}
