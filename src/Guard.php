<?php

declare(strict_types=1);

namespace Siteinel\Php;

use Siteinel\Core\AiAgent\PathRules;
use Siteinel\Core\Behavior\BrowserSignals;
use Siteinel\Core\Behavior\BrowsingMonitor;
use Siteinel\Core\Behavior\Detection;
use Siteinel\Core\Behavior\Event;
use Siteinel\Core\Behavior\Suspicion;
use Siteinel\Core\Challenge\AllowToken;
use Siteinel\Core\Challenge\L0ChallengeService;
use Siteinel\Core\Challenge\L0Renderer;
use Siteinel\Core\Decision\Action;
use Siteinel\Core\Decision\Context;
use Siteinel\Core\Decision\Decision;
use Siteinel\Core\Decision\DecisionEngine;
use Siteinel\Core\Decision\Plan;
use Siteinel\Core\Ip\IpAddress;
use Siteinel\Core\Ip\VisitorAddress;
use Siteinel\Core\IpList\IpList;
use Siteinel\Core\Support\VisitorText;

/** Decides about one visit, in the same order as every Siteinel client: user agent, address, behavior. */
final class Guard
{
    /** Wrong captchas within a day, and none right, that close the site to an address for a day. */
    public const WRONG_CAPTCHAS = 5;

    private const DAY = 86400;

    /** How long an address that behaved like a bot gets captchas. */
    private const SUSPECT_SECONDS = 3600;

    private const ASSETS = ['css', 'js', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'svg', 'ico', 'woff', 'woff2', 'ttf', 'map', 'mp4', 'webm', 'pdf'];

    /** Decisions that wrong captchas do not change: refused by name, or let in for who they are. */
    private const SETTLED = ['ai_user_agent', 'search_engine_blocked', 'search_engine', 'invalid_ip', 'allow_token', 'ai_allowed_url'];

    private VisitorAddress $visitor;

    private int $now;

    /**
     * @param  array<array-key, mixed>  $server  $_SERVER
     * @param  array<array-key, mixed>  $cookies  $_COOKIE
     * @param  array<array-key, mixed>  $post  $_POST
     */
    public function __construct(private Store $store, private Settings $settings, private array $server, private array $cookies, private array $post, private int $nowMs)
    {
        $this->now = intdiv($nowMs, 1000);
        $this->visitor = VisitorAddress::detect($this->text('REMOTE_ADDR'), $server['HTTP_CF_CONNECTING_IP'] ?? null, $server['HTTP_X_FORWARDED_FOR'] ?? null, $server['HTTP_X_REAL_IP'] ?? null, $settings->proxies);
    }

    /** The answer for a visitor who does not get the page, or null. */
    public function check(): ?Response
    {
        if (! $this->settings->checks([$this->uri(), ...$this->aliases()])) {
            return null;
        }
        if (random_int(1, 500) === 1) {
            $this->store->prune($this->now);
        }
        $list = $this->store->listFor($this->visitor->address);
        $decision = $this->decide($list);

        if ($decision->action === Action::Block) {
            return $this->refuse();
        }
        if ($decision->action === Action::Challenge) {
            return $this->challenge();
        }
        if ($this->settings->behavior && $decision->reason !== 'search_engine') {
            $this->watch($decision, $list?->policy->detection() ?? new Detection);
        }

        return null;
    }

    private function decide(?IpList $list): Decision
    {
        $token = $this->cookies[AllowToken::COOKIE] ?? null;
        $decision = (new DecisionEngine(Plan::NoAccount))->decide(new Context(
            ip: $this->visitor->address,
            userAgent: $this->text('HTTP_USER_AGENT'),
            hasValidAllowToken: is_string($token) && (new AllowToken($this->store->secret()))->isValid($token, $this->visitor->address, $this->now),
            blockConfirmed: $this->settings->blockListed,
            requestUri: $this->uri(),
            aiDisallowedPaths: $this->settings->closed,
            aiAllowedPaths: $this->settings->open,
            blockSearchEngines: $this->settings->blockSearchEngines,
            suspiciousBehavior: $this->settings->behavior && $this->store->count($this->owner(), 'suspect', self::SUSPECT_SECONDS, $this->now) > 0,
            signatureAgent: $this->text('HTTP_SIGNATURE_AGENT'),
            requestMethod: $this->method(),
            aliases: $this->aliases(),
        ), $list);

        $isClosed = ! in_array($decision->reason, self::SETTLED, true) && $this->countsCaptchas()
            && $this->store->count($this->owner(), 'closed', self::DAY, $this->now) > 0;

        return $isClosed ? new Decision(Action::Block, 'failed_captchas') : $decision;
    }

    /** Show the captcha, or judge the answer to it. */
    private function challenge(): Response
    {
        // The answer comes from our own page. Another site must not be able to answer wrongly for its visitors.
        $post = $this->method() === 'POST' && $this->text('HTTP_SEC_FETCH_SITE') !== 'cross-site' ? $this->post : [];
        $sound = ($post[L0Renderer::FIELD_SOUND] ?? null) === '1';
        $token = $post[L0Renderer::FIELD_TOKEN] ?? null;
        if (! is_string($token)) {
            return $this->ask(null, $sound);
        }
        $answer = $post[L0Renderer::FIELD_ANSWER] ?? '';
        $result = (new L0ChallengeService($this->store->secret()))->verify($token, is_string($answer) ? $answer : '', $this->visitor->address, $this->nowMs);
        // Only the first answer to a captcha counts, or a bot would send every choice.
        $isFirst = $this->store->hit($this->visitor->address, 'answered:'.L0ChallengeService::tokenId($token), L0ChallengeService::MAX_AGE_SECONDS, $this->now) === 1;
        if ($result->passed && $result->allowToken !== null && $isFirst) {
            $this->store->forget($this->owner(), 'wrong');

            return Response::pass($this->selfUrl(), $result->allowToken, $this->now + AllowToken::DEFAULT_TTL, $this->isHttps());
        }
        // An answer that came too late, or was sent twice, says nothing about the visitor.
        if (in_array($result->reason, ['wrong_answer', 'too_fast'], true) && $this->countsCaptchas()
            && $this->store->hit($this->owner(), 'wrong', self::DAY, $this->now) >= self::WRONG_CAPTCHAS) {
            $this->store->forget($this->owner(), 'wrong');
            $this->store->hit($this->owner(), 'closed', self::DAY, $this->now);

            return $this->refuse();
        }

        return $this->ask('That was not right. Please try again.', $sound);
    }

    private function ask(?string $error, bool $sound): Response
    {
        $service = new L0ChallengeService($this->store->secret());
        $challenge = $sound ? $service->issueSound($this->visitor->address, $this->nowMs) : $service->issue($this->visitor->address, $this->nowMs);

        return Response::captcha(L0Renderer::render($challenge, $this->selfUrl(), '', $error, $this->language()));
    }

    private function refuse(): Response
    {
        return Response::refuse(VisitorText::get('Access denied.', $this->language()));
    }

    /** Look at a visitor who gets the page. When the signs add up, the next page starts with a captcha. */
    private function watch(Decision $decision, Detection $detection): void
    {
        $ip = $this->visitor->address;
        $agent = $this->text('HTTP_USER_AGENT');
        $server = ['HTTPS' => $this->isHttps() ? 'on' : 'off', 'REQUEST_URI' => $this->uri(), 'REQUEST_METHOD' => $this->method()] + $this->server;
        $this->store->write(function () use ($ip, $agent, $server, $decision, $detection): void {
            // What a page loads says something about the page, not about its reader.
            $byPage = BrowserSignals::claimsBrowser($agent) && ! BrowsingMonitor::isAnomalousAgent($agent, $detection->toolAgents) && BrowserSignals::isLoadedByPage($server);
            $isAsset = in_array(pathinfo(PathRules::normalizePath($this->uri()), PATHINFO_EXTENSION), self::ASSETS, true);
            $events = $byPage ? [] : (new BrowsingMonitor($this->store, $detection->thresholds, $detection->toolAgents))->observe($ip, $agent, $this->uri(), $isAsset, $this->now);
            $events = [...$events, ...(new BrowserSignals($this->store, $detection))->observe($ip, $server, $this->now, false)];
            $events = array_values(array_filter($events, static fn (Event $event): bool => $event->type->isSuspicious()));
            if ($events !== [] && (new Suspicion($this->store, $detection))->add($ip, $events, $this->now, $decision->reason === 'listed_mid')) {
                $this->store->hit($this->owner(), 'suspect', self::SUSPECT_SECONDS, $this->now);
            }
        });
    }

    /**
     * Whether wrong captchas may close the site to this address. Not to one that many people may share: a proxy
     * in the server's own network that does not say who called it, or one that we do not know.
     */
    private function countsCaptchas(): bool
    {
        return $this->visitor->claimed === null
            && filter_var($this->visitor->address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    /** One name per IPv6 /64: its owner has endless addresses, and could start over with each. */
    private function owner(): string
    {
        $address = IpAddress::tryParse($this->visitor->address);

        return $address === null || $address->version === 4 ? $this->visitor->address : bin2hex(substr($address->packed, 0, 8)).'/64';
    }

    /**
     * The same page under another name: /index.php/members is /members to most routers.
     *
     * @return list<string>
     */
    private function aliases(): array
    {
        $info = $this->text('PATH_INFO');
        if ($info === '') {
            return [];
        }
        $alias = rtrim(dirname($this->text('SCRIPT_NAME')), '/\\').$info;
        if (rtrim(PathRules::normalizePath($alias), '/') === rtrim(PathRules::normalizePath($this->uri()), '/')) {
            return [];
        }
        $query = $this->text('QUERY_STRING');

        return [$alias.($query === '' ? '' : '?'.$query)];
    }

    /** Relative, so never the Host header. Browsers read "\" as "/": "/\host" would lead to another site. */
    private function selfUrl(): string
    {
        return preg_match('#^/(?![/\\\\])[^\\\\\x00-\x1f\x7f]*$#', $this->uri()) === 1 ? $this->uri() : '/';
    }

    private function isHttps(): bool
    {
        return ! in_array(strtolower($this->text('HTTPS')), ['', 'off'], true)
            || ($this->visitor->isProxied && strtolower($this->text('HTTP_X_FORWARDED_PROTO')) === 'https');
    }

    private function method(): string
    {
        return strtoupper($this->text('REQUEST_METHOD')) ?: 'GET';
    }

    private function uri(): string
    {
        return $this->text('REQUEST_URI') ?: '/';
    }

    private function language(): string
    {
        return VisitorText::negotiate($this->text('HTTP_ACCEPT_LANGUAGE'));
    }

    private function text(string $key): string
    {
        $value = $this->server[$key] ?? '';

        return is_scalar($value) ? (string) $value : '';
    }
}
