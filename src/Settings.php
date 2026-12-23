<?php

declare(strict_types=1);

namespace Siteinel\Php;

use Siteinel\Core\AiAgent\PathRules;

/** What the owner decided. The parameters are explained at Siteinel::protect(). */
final class Settings
{
    /** @var list<string> */
    public readonly array $closed;

    /** @var list<string> */
    public readonly array $open;

    /** @var list<string> */
    public readonly array $only;

    /** @var list<string> */
    public readonly array $except;

    /**
     * @param  array<mixed>  $closed
     * @param  array<mixed>  $open
     * @param  array<mixed>  $only
     * @param  array<mixed>  $except
     * @param  list<string>  $proxies
     */
    public function __construct(
        array $closed = PathRules::WHOLE_SITE,
        array $open = [],
        array $only = [],
        array $except = [],
        public readonly bool $blockListed = false,
        public readonly bool $blockSearchEngines = false,
        public readonly bool $behavior = true,
        public readonly array $proxies = [],
    ) {
        $this->closed = self::rules($closed);
        $this->open = self::rules($open);
        $this->only = self::rules($only);
        $this->except = self::rules($except);
    }

    /** @param  non-empty-list<string>  $uris  Every name of the page that is asked for. */
    public function checks(array $uris): bool
    {
        $only = new PathRules($this->only);
        $except = new PathRules($this->except);
        $isMeant = $this->only === [] || array_any($uris, $only->matches(...));

        return $isMeant && ! array_all($uris, $except->matches(...));
    }

    /**
     * @param  array<mixed>  $rules
     * @return list<string>
     */
    private static function rules(array $rules): array
    {
        $clean = [];
        foreach ($rules as $rule) {
            $rule = is_string($rule) ? trim($rule) : '';
            if ($rule !== '') {
                $clean[] = in_array($rule[0], ['/', '*'], true) ? $rule : '/'.$rule;
            }
        }

        return $clean;
    }
}
