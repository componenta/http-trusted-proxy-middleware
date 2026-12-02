<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\TrustedProxy;

use Componenta\Stdlib\IpAddress;
use Componenta\Stdlib\IpNetwork;

/** @internal */
final readonly class TrustedNetworks
{
    /** @var list<IpNetwork> */
    private array $networks;

    public function __construct(TrustedProxyConfiguration $configuration)
    {
        $networks = [];
        foreach ($configuration->effectiveProxies() as $entry) {
            $network = IpNetwork::fromString($entry);

            // The middleware normalizes mapped peers to IPv4. Only networks
            // entirely inside the mapped /96 range receive the same conversion.
            if ($network->prefixLength >= 96 && ($mapped = $network->networkAddress->mappedV4()) !== null) {
                $network = IpNetwork::fromAddress($mapped, $network->prefixLength - 96);
            }

            $networks[] = $network;
        }
        $this->networks = $networks;
    }

    public static function normalize(string $address): ?string
    {
        return self::parseAddress($address)?->value;
    }

    public function contains(string|IpAddress $address): bool
    {
        $ip = is_string($address) ? self::parseAddress($address) : ($address->mappedV4() ?? $address);
        if ($ip === null) {
            return false;
        }

        foreach ($this->networks as $network) {
            if ($network->contains($ip)) {
                return true;
            }
        }

        return false;
    }

    public static function parseAddress(string $address): ?IpAddress
    {
        // IpAddress accepts surrounding ASCII spaces. REMOTE_ADDR and already
        // parsed forwarding nodes must remain strict at this trust boundary.
        if ($address !== trim($address, ' ')) {
            return null;
        }
        $ip = IpAddress::tryFromString($address);

        return $ip?->mappedV4() ?? $ip;
    }
}
