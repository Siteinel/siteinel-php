<?php

declare(strict_types=1);

namespace Siteinel\Php;

use InvalidArgumentException;
use Throwable;

/** The one call a site makes, before it sends anything: see the README. */
final class Siteinel
{
    /**
     * Check the visitor of this request. Bots get a 403 or a captcha and the script ends here; everybody else
     * gets the page. So does everybody when the check itself fails: the reason is in PHP's error log.
     *
     * Rules for addresses are written as in robots.txt: "/blog/", "/*.pdf$". The longer rule wins.
     *
     * @param  string  $storage  A folder outside the public one that PHP may write to. Made when it is missing.
     * @param  list<string>  $closed  Closed to bots that say they are AI.
     * @param  list<string>  $open  Open to them after all.
     * @param  list<string>  $only  Check nothing but these. Empty: every address.
     * @param  list<string>  $except  Never check these.
     * @param  bool  $blockListed  403 instead of a captcha for addresses that surely belong to a bot.
     * @param  bool  $blockSearchEngines  Also refuse Google, Bing and other search engines.
     * @param  bool  $behavior  Also judge how visitors behave.
     * @param  list<string>  $proxies  Addresses of your proxy or load balancer, when it is not in the server's own network.
     *
     * @throws InvalidArgumentException when the storage folder is public
     */
    public static function protect(
        string $storage,
        array $closed = ['/'],
        array $open = [],
        array $only = [],
        array $except = [],
        bool $blockListed = false,
        bool $blockSearchEngines = false,
        bool $behavior = true,
        array $proxies = [],
    ): void {
        if (PHP_SAPI === 'cli') {
            return;
        }
        self::refusePublic($storage, $_SERVER['DOCUMENT_ROOT'] ?? '');
        try {
            $settings = new Settings($closed, $open, $only, $except, $blockListed, $blockSearchEngines, $behavior, $proxies);
            $guard = new Guard(new Store($storage), $settings, $_SERVER, $_COOKIE, $_POST, (int) (microtime(true) * 1000));
            $response = $guard->check();
        } catch (Throwable $e) {
            error_log('Siteinel could not check a visitor: '.$e->getMessage());

            return;
        }
        if ($response !== null) {
            $response->send();
            exit;
        }
    }

    /** The folder holds the key that signs captchas. A web server would hand it to anybody who asks. */
    public static function refusePublic(string $storage, mixed $public): void
    {
        $public = is_string($public) && $public !== '' ? realpath($public) : false;
        if ($public === false) {
            return;
        }
        // The folder may not exist yet: look at the nearest one that does.
        $missing = '';
        for ($folder = $storage; ($real = realpath($folder)) === false && dirname($folder) !== $folder; $folder = dirname($folder)) {
            $missing = '/'.basename($folder).$missing;
        }
        if (str_starts_with(strtr($real.$missing, '\\', '/').'/', rtrim(strtr($public, '\\', '/'), '/').'/')) {
            throw new InvalidArgumentException('Siteinel: the storage folder must be outside the public folder of the website.');
        }
    }
}
