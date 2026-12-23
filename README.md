# Siteinel for PHP (beta)

> **Not released yet.** The code comes with the first release, and the commands below work from then on.

[![Tests](https://github.com/Siteinel/siteinel-php/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Siteinel/siteinel-php/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/Siteinel/siteinel-php?include_prereleases)](https://github.com/Siteinel/siteinel-php/releases)
[![License: GPL v2 or later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE.txt)

Keeps AI bots out of a PHP site that uses no framework. One line at the top checks every visitor on your own server, in this order:

1. **User agent.** Bots that say they are AI (GPTBot, ClaudeBot, PerplexityBot and others) get 403.
2. **IP address.** Visitors from the published addresses of AI companies get a captcha, whatever name they use.
3. **Behavior.** Visitors that act like a bot get a captcha on their next page.

Google and Bing are let through. If the check fails, visitors get the page, and PHP's error log says why.

**This beta works without an account and contacts no server.** Its list comes with the package and is renewed when you update it. Connecting a site to an account at [siteinel.app](https://siteinel.app) is not possible yet. For Laravel, use [siteinel/laravel](https://github.com/Siteinel/siteinel-laravel), for WordPress [the plugin](https://github.com/Siteinel/siteinel-wp).

## Install

You need PHP 8.5 with `pdo_sqlite` (SQLite 3.35 or newer).

```bash
composer require siteinel/php:^0.1@beta
```

At the top of your `index.php`, before anything is sent:

```php
require __DIR__.'/../vendor/autoload.php';

Siteinel\Php\Siteinel::protect(storage: __DIR__.'/../siteinel-data');
```

The storage folder is made on the first visit. PHP must be able to write there, and it **must be outside the public folder**, because it holds the key that signs captchas. Siteinel stops with an error otherwise.

**Many PHP files instead of one `index.php`?** Put the two lines into a file outside the public folder, such as `/home/you/siteinel.php`, and have PHP run it before every page. In `.user.ini` in the public folder, or in `php.ini`:

```ini
auto_prepend_file = /home/you/siteinel.php
```

## Check that it works

```bash
curl -I -A "GPTBot/1.3" https://example.com/     # 403
```

In your browser, the site looks as before.

## Settings

```php
Siteinel\Php\Siteinel::protect(
    storage: __DIR__.'/../siteinel-data',
    open: ['/blog/'],
    except: ['/health$', '/webhooks/'],
);
```

| Setting | At first | What it does |
| --- | --- | --- |
| `closed` | `['/']` | Closed to bots that say they are AI |
| `open` | none | Open to them after all |
| `only` | everything | Check nothing but these, such as `['/login', '/checkout']` |
| `except` | none | Never check these. Put webhooks and health checks here |
| `blockListed` | `false` | 403 instead of a captcha for addresses that surely belong to a bot |
| `blockSearchEngines` | `false` | Refuse search engines too |
| `behavior` | `true` | Judge how visitors behave |
| `proxies` | none | Addresses of your proxy or load balancer, when it is not in the server's own network. Cloudflare is recognized |

Addresses are written as in robots.txt: `/blog/` is everything below it, `*` stands for anything, and `$` for the end. The longer rule wins.

## Good to know

- Images, PDFs and HTML files are sent by the web server, so Siteinel does not see them.
- A page cache or CDN in front of PHP answers before Siteinel can. Do not let it cache pages that bots must not read.
- Five wrong captchas within a day, and none right, close the site to an address for 24 hours.
- Visitors' addresses are stored only as hashes, and removed after a day at most, once other visitors come by.
- With several servers, each one counts for itself, and a captcha solved on one does not count on another. Keep visitors on the same server. A network drive is no place for the storage folder.
- Locked out, or something is odd? Delete the storage folder. It starts over.
- A new list comes with `composer update siteinel/php`.

## Support

- Help: [help@siteinel.app](mailto:help@siteinel.app)
- A bug or an idea: [open an issue](https://github.com/Siteinel/siteinel-php/issues). Leave out IP addresses and keys.
- **A security problem, or a way past the protection:** please [report it privately](https://github.com/Siteinel/siteinel-php/security/advisories/new), or write to [help@siteinel.app](mailto:help@siteinel.app) with "Security" in the subject.

## Contribute

Make a `bug/…` or `feature/…` branch from **`dev`** in your fork, and open a pull request into `dev`. Setup and rules: [CONTRIBUTING.md](.github/CONTRIBUTING.md).

## License

[GPL-2.0-or-later](LICENSE.txt). A service by [Excellent InGenuity LLC](https://excellentingenuity.com).
