<?php

declare(strict_types=1);

namespace Siteinel\Php;

use PDO;
use RuntimeException;
use Siteinel\Core\Behavior\CounterStore;
use Siteinel\Core\Ip\Cidr;
use Siteinel\Core\Ip\IpAddress;
use Siteinel\Core\IpList\IpList;
use Throwable;

/**
 * Everything the package remembers, in one SQLite file: its key, the list with one row per network, so that a
 * visitor costs one small query however long it is, and short-lived counters under hashed addresses.
 */
final class Store implements CounterStore
{
    private const SCHEMA = 1;

    /** Seconds to wait for another visitor's write. After that this one gets the page unchecked. */
    private const PATIENCE = 1;

    private const BUNDLED = __DIR__.'/../resources/baseline-list.json';

    private PDO $db;

    private ?string $secret = null;

    public function __construct(string $folder, private string $listFile = self::BUNDLED)
    {
        if (! is_dir($folder) && ! @mkdir($folder, 0700, true) && ! is_dir($folder)) {
            throw new RuntimeException('the storage folder cannot be made');
        }
        $file = $folder.'/siteinel.sqlite';
        $isNew = ! is_file($file);
        $this->db = new PDO('sqlite:'.$file, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_TIMEOUT => self::PATIENCE]);
        if ($isNew) {
            @chmod($file, 0600);
            @file_put_contents($folder.'/.gitignore', "*\n");
        }
        $this->db->exec('PRAGMA synchronous = NORMAL');
        if ($this->number('PRAGMA user_version') !== self::SCHEMA) {
            $this->setUp();
        }
    }

    /** Signs captchas and the cookie of visitors who passed one. */
    public function secret(): string
    {
        return $this->secret ??= $this->value('secret') ?? throw new RuntimeException('the key is missing: delete the storage folder to start over');
    }

    /** The list reduced to the entries that cover an address, with its policy and all names. */
    public function listFor(string $ip): ?IpList
    {
        $list = $this->header();
        $prefixes = $list['prefixes'];
        unset($list['prefixes'], $list['file']);
        $list['block'] = $list['allow'] = [];
        $address = IpAddress::tryParse($ip);
        if ($address !== null) {
            $networks = [];
            foreach ($prefixes[$address->version] ?? [] as $prefix) {
                $networks[] = bin2hex(Cidr::mask($address->packed, (int) $prefix)).'/'.$prefix;
            }
            if ($networks !== []) {
                $rows = $this->db->prepare('SELECT kind, entry FROM ranges WHERE network IN ('.implode(',', array_fill(0, count($networks), '?')).')');
                $rows->execute($networks);
                foreach ($rows as $row) {
                    $list[$row['kind']][] = json_decode((string) $row['entry'], true);
                }
            }
        }

        return IpList::fromArray($list);
    }

    /** A window starts with the first hit. */
    public function hit(string $ip, string $bucket, int $windowSeconds, int $now): int
    {
        $count = $this->db->prepare('INSERT INTO counters (id, hits, until) VALUES (:id, 1, :until)
            ON CONFLICT (id) DO UPDATE SET hits = CASE WHEN until <= :now THEN 1 ELSE hits + 1 END, until = CASE WHEN until <= :now THEN excluded.until ELSE until END
            RETURNING hits');
        $count->execute(['id' => $this->id($ip, $bucket), 'until' => $now + $windowSeconds, 'now' => $now]);

        return (int) $count->fetchColumn();
    }

    public function count(string $ip, string $bucket, int $windowSeconds, int $now): int
    {
        $count = $this->db->prepare('SELECT hits FROM counters WHERE id = ? AND until > ?');
        $count->execute([$this->id($ip, $bucket), $now]);

        return (int) $count->fetchColumn();
    }

    public function distinct(string $ip, string $bucket, string $value, int $windowSeconds, int $now): int
    {
        return $this->hit($ip, $bucket."\n".$value, $windowSeconds, $now) === 1
            ? $this->hit($ip, $bucket.'#', $windowSeconds, $now)
            : $this->count($ip, $bucket.'#', $windowSeconds, $now);
    }

    public function forget(string $ip, string $bucket): void
    {
        $this->db->prepare('DELETE FROM counters WHERE id = ?')->execute([$this->id($ip, $bucket)]);
    }

    /**
     * Several counters at once cost one write to the disk.
     *
     * @template T
     *
     * @param  callable(): T  $change
     * @return T
     */
    public function write(callable $change): mixed
    {
        $this->db->exec('BEGIN IMMEDIATE');
        try {
            $result = $change();
            $this->db->exec('COMMIT');

            return $result;
        } catch (Throwable $e) {
            $this->db->exec('ROLLBACK');
            throw $e;
        }
    }

    public function prune(int $now): void
    {
        $this->db->prepare('DELETE FROM counters WHERE until <= ?')->execute([$now]);
    }

    private function setUp(): void
    {
        $this->db->exec('PRAGMA journal_mode = WAL'); // Visitors can read while another one writes.
        $this->write(function (): void {
            if ($this->number('PRAGMA user_version') === self::SCHEMA) {
                return; // Another visitor was first.
            }
            $this->db->exec('CREATE TABLE facts (name TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID');
            $this->db->exec('CREATE TABLE ranges (network TEXT NOT NULL, kind TEXT NOT NULL, entry TEXT NOT NULL, PRIMARY KEY (network, kind)) WITHOUT ROWID');
            $this->db->exec('CREATE TABLE counters (id TEXT PRIMARY KEY, hits INTEGER NOT NULL, until INTEGER NOT NULL) WITHOUT ROWID');
            $this->db->exec('CREATE INDEX counters_until ON counters (until)');
            $this->remember('secret', bin2hex(random_bytes(32)));
            $this->db->exec('PRAGMA user_version = '.self::SCHEMA);
        });
    }

    /** @return array<string, mixed> The list without its networks, brought in again when an update of the package changed it. */
    private function header(): array
    {
        $file = filesize($this->listFile).'-'.filemtime($this->listFile);
        $header = json_decode($this->value('list') ?? '', true);
        if (is_array($header) && $header['file'] === $file) {
            return $header;
        }
        $list = json_decode((string) file_get_contents($this->listFile), true, 512, JSON_THROW_ON_ERROR);

        return $this->write(function () use ($list, $file): array {
            $this->db->exec('DELETE FROM ranges');
            $insert = $this->db->prepare('INSERT OR REPLACE INTO ranges (network, kind, entry) VALUES (?, ?, ?)');
            $prefixes = [4 => [], 6 => []];
            foreach (['block', 'allow'] as $kind) {
                foreach ($list[$kind] ?? [] as $entry) {
                    $cidr = Cidr::parse((string) $entry['cidr']);
                    $prefixes[$cidr->version][$cidr->prefix] = true;
                    $insert->execute([bin2hex($cidr->network).'/'.$cidr->prefix, $kind, json_encode($entry, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION)]);
                }
            }
            unset($list['block'], $list['allow']);
            $header = $list + ['file' => $file, 'prefixes' => array_map(array_keys(...), $prefixes)];
            $this->remember('list', json_encode($header, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION));

            return $header;
        });
    }

    private function value(string $name): ?string
    {
        $value = $this->db->prepare('SELECT value FROM facts WHERE name = ?');
        $value->execute([$name]);
        $found = $value->fetchColumn();

        return is_string($found) ? $found : null;
    }

    private function remember(string $name, string $value): void
    {
        $this->db->prepare('INSERT OR REPLACE INTO facts (name, value) VALUES (?, ?)')->execute([$name, $value]);
    }

    private function number(string $sql): int
    {
        $result = $this->db->query($sql);

        return $result === false ? 0 : (int) $result->fetchColumn();
    }

    private function id(string $ip, string $bucket): string
    {
        return substr(hash_hmac('sha256', $ip.'|'.$bucket, $this->secret()), 0, 40);
    }
}
