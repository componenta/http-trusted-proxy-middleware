<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\TrustedProxy\Tests;

use Componenta\Http\Middleware\TrustedProxy\TrustedNetworks;
use Componenta\Http\Middleware\TrustedProxy\TrustedProxyConfiguration;
use PHPUnit\Framework\TestCase;

final class TrustedNetworksTest extends TestCase
{
    public function testMappedNetworkTrustMatchesIndependentFamilyAndPrefixOracle(): void
    {
        // The middleware's normalization policy is deliberately different from
        // strict IpNetwork membership. Verify every prefix, including /95 and
        // /96, without using IpAddress or IpNetwork to calculate expectations.
        $source = '::ffff:192.0.2.129';
        $v6Bits = self::bits(inet_pton($source));
        $v4Bits = self::bits(inet_pton('192.0.2.129'));
        $peers = [
            ['0.0.0.0', '0.0.0.0', true],
            ['192.0.2.0', '192.0.2.0', true],
            ['192.0.2.128', '192.0.2.128', true],
            ['192.0.2.129', '192.0.2.129', true],
            ['192.0.2.130', '192.0.2.130', true],
            ['192.0.3.1', '192.0.3.1', true],
            ['255.255.255.255', '255.255.255.255', true],
            ['::FFFF:c000:281', '192.0.2.129', true],
            ['::ffff:192.0.2.128', '192.0.2.128', true],
            ['::ffff:192.0.3.1', '192.0.3.1', true],
            ['::fffe:c000:281', '::fffe:c000:281', false],
            ['::192.0.2.129', '::192.0.2.129', false],
            ['::1', '::1', false],
            ['2001:db8::1', '2001:db8::1', false],
        ];

        for ($prefix = 0; $prefix <= 128; ++$prefix) {
            $trusted = new TrustedNetworks(new TrustedProxyConfiguration([$source . '/' . $prefix]));
            foreach ($peers as [$input, $normalized, $isV4]) {
                $packed = inet_pton($normalized);
                self::assertNotFalse($packed);
                $bits = self::bits($packed);

                if ($prefix >= 96) {
                    $expected = $isV4
                        && substr($bits, 0, $prefix - 96) === substr($v4Bits, 0, $prefix - 96);
                } else {
                    $expected = !$isV4
                        && substr($bits, 0, $prefix) === substr($v6Bits, 0, $prefix);
                }

                self::assertSame($expected, $trusted->contains($input), "$source/$prefix versus $input");
                self::assertSame(inet_ntop($packed), TrustedNetworks::normalize($input));
                $address = TrustedNetworks::parseAddress($input);
                self::assertNotNull($address);
                self::assertSame($expected, $trusted->contains($address));
            }
        }
    }

    public function testNativeIpv4NetworksMatchAllPrefixesWithoutTrustingOtherFamilies(): void
    {
        $source = '192.0.2.129';
        $sourceBits = self::bits(inet_pton($source));
        $addresses = ['0.0.0.0', '192.0.2.0', '192.0.2.128', '192.0.2.129', '192.0.2.130', '192.0.3.1', '255.255.255.255'];

        for ($prefix = 0; $prefix <= 32; ++$prefix) {
            $trusted = new TrustedNetworks(new TrustedProxyConfiguration([$source . '/' . $prefix]));
            foreach ($addresses as $address) {
                $expected = substr(self::bits(inet_pton($address)), 0, $prefix) === substr($sourceBits, 0, $prefix);
                self::assertSame($expected, $trusted->contains($address));
                self::assertSame($expected, $trusted->contains('::ffff:' . $address));
            }
            self::assertFalse($trusted->contains('::192.0.2.129'));
            self::assertFalse($trusted->contains('2001:db8::1'));
        }
    }

    public function testMalformedInputsCannotBecomeTrustedEvenWithBothZeroPrefixes(): void
    {
        $trusted = new TrustedNetworks(new TrustedProxyConfiguration(['0.0.0.0/0', '::/0']));
        foreach (['', ' ', ' 192.0.2.1', '192.0.2.1 ', "192.0.2.1\0", "192.0.2.1\n", '192.0.2.1/32', '192.00.2.1', '::1%eth0', '[::1]', '::/0'] as $address) {
            self::assertNull(TrustedNetworks::normalize($address));
            self::assertFalse($trusted->contains($address));
        }
        self::assertTrue($trusted->contains('192.0.2.1'));
        self::assertTrue($trusted->contains('::1'));
        self::assertTrue($trusted->contains('::ffff:192.0.2.1'));
    }

    private static function bits(string $packed): string
    {
        return implode('', array_map(
            static fn (string $byte): string => str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT),
            str_split($packed),
        ));
    }
}
