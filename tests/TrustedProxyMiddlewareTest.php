<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\TrustedProxy\Tests;

use Componenta\Http\Middleware\TrustedProxy\TrustedHeaders;
use Componenta\Http\Middleware\TrustedProxy\TrustedProxyConfiguration;
use Componenta\Http\Middleware\TrustedProxy\TrustedProxyMiddleware;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class TrustedProxyMiddlewareTest extends TestCase
{
    public function testTrustedPeerWithoutForwardingLeavesTheUriUntouched(): void
    {
        $factory = new Psr17Factory();
        $uri = 'http://internal.test:8080/health';
        $params = ['REMOTE_ADDR' => '192.0.2.1'];
        $downstream = $factory->createServerRequest('GET', $uri, $params)
            ->withAttribute(TrustedProxyMiddleware::ATTR_CLIENT_IP, '192.0.2.1');
        $request = $this->createMock(ServerRequestInterface::class);
        $request->method('getServerParams')->willReturn($params);
        $request->expects(self::never())->method('getUri');
        $request->expects(self::never())->method('withUri');
        $request->expects(self::once())->method('withAttribute')
            ->with(TrustedProxyMiddleware::ATTR_CLIENT_IP, '192.0.2.1')->willReturn($downstream);
        $response = $factory->createResponse(204);
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::once())->method('handle')->with($downstream)->willReturn($response);
        $middleware = new TrustedProxyMiddleware(new TrustedProxyConfiguration(['192.0.2.0/24']));

        self::assertSame($response, $middleware->process($request, $handler));
    }

    public function testTrustedRequestReadsMultipleForwardedFieldValues(): void
    {
        $request = $this->processRequest(TrustedHeaders::Forwarded, [
            'Forwarded' => [
                'for=192.0.2.10;proto=https;host="public.test:8443"',
                'for=10.0.0.2;proto=http;host=internal.test',
            ],
        ]);

        self::assertSame('192.0.2.10', $request->getAttribute(TrustedProxyMiddleware::ATTR_CLIENT_IP));
        self::assertSame('https://public.test:8443/', (string) $request->getUri());
        self::assertFalse($request->hasHeader('Forwarded'));
    }

    public function testForwardedUsesOneTrustBoundaryAndUnderstandsQuotedStrings(): void
    {
        $request = $this->processRequest(TrustedHeaders::Forwarded, [
            'Forwarded' => 'for=203.0.113.99;host=untrusted.test, for=192.0.2.10;host="public.test:8443";proto=https;ext="a,b;c", for=10.0.0.2;host=internal.test',
        ]);
        self::assertSame('192.0.2.10', $request->getAttribute('client_ip'));
        self::assertSame('https://public.test:8443/', (string) $request->getUri());
        self::assertFalse($request->hasHeader('Forwarded'));
    }

    public function testForwardedModeIgnoresOtherFieldsWhenForwardedIsAbsent(): void
    {
        $request = $this->processRequest(TrustedHeaders::Forwarded, [
            'X-Forwarded-For' => '192.0.2.10',
            'X-Forwarded-Host' => 'public.test',
            'X-Forwarded-Proto' => 'https',
        ]);

        self::assertSame('10.0.0.1', $request->getAttribute('client_ip'));
        self::assertSame('http://internal.test:8080/', (string) $request->getUri());
        self::assertFalse($request->hasHeader('X-Forwarded-For'));
        self::assertFalse($request->hasHeader('X-Forwarded-Host'));
        self::assertFalse($request->hasHeader('X-Forwarded-Proto'));
    }

    public function testUnknownHopDoesNotExposeEarlierClaims(): void
    {
        $request = $this->processRequest(TrustedHeaders::Forwarded, [
            'Forwarded' => 'for=203.0.113.99;host=untrusted.test, for=unknown',
        ]);
        self::assertSame('10.0.0.1', $request->getAttribute('client_ip'));
        self::assertSame('http://internal.test:8080/', (string) $request->getUri());
    }

    public function testNonstandardForwardedPortExtensionIsIgnored(): void
    {
        $request = $this->processRequest(TrustedHeaders::Forwarded, [
            'Forwarded' => 'for=192.0.2.10;host="public.test:8443";proto=https;port=4444',
        ]);
        self::assertSame(8443, $request->getUri()->getPort());
    }

    public function testMissingPortPreservesOriginalUri(): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, ['X-Forwarded-For' => '192.0.2.10']);
        self::assertSame(8080, $request->getUri()->getPort());
    }

    public function testAllDoesNotFallBackToOtherFamilyForMissingFields(): void
    {
        $request = $this->processRequest(TrustedHeaders::All, [
            'Forwarded' => 'for=192.0.2.10',
            'X-Forwarded-Host' => 'untrusted.test',
        ]);
        self::assertSame('internal.test', $request->getUri()->getHost());
    }

    public function testMissingPeerLeavesTheClientUnknownAndTheOriginalUriIntact(): void
    {
        $request = $this->processRequest(TrustedHeaders::All, [
            'Forwarded' => 'for=192.0.2.10;host=public.test;proto=https',
        ], peer: null);

        self::assertSame('', $request->getAttribute('client_ip'));
        self::assertSame('http://internal.test:8080/', (string) $request->getUri());
        self::assertFalse($request->hasHeader('Forwarded'));
    }

    public function testUntrustedPeerCannotSupplyForwardingHeaders(): void
    {
        $request = $this->processRequest(TrustedHeaders::All, ['Forwarded' => 'for=192.0.2.10;host=untrusted.test'], '203.0.113.10');
        self::assertSame('203.0.113.10', $request->getAttribute('client_ip'));
        self::assertSame('internal.test', $request->getUri()->getHost());
        self::assertFalse($request->hasHeader('Forwarded'));
    }

    public function testEquivalentIpv6AddressIsTrusted(): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, ['X-Forwarded-For' => '192.0.2.10'], '2001:0db8:0:0:0:0:0:1');
        self::assertSame('192.0.2.10', $request->getAttribute('client_ip'));
    }

    public function testMappedPeerMatchesTrustedIpv4Network(): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, ['X-Forwarded-For' => '192.0.2.10'], '::ffff:a00:1');
        self::assertSame('192.0.2.10', $request->getAttribute('client_ip'));
    }

    public function testMalformedXForwardedHopStopsTrustTraversal(): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, [
            'X-Forwarded-For' => '203.0.113.99, invalid, 10.0.0.2',
            'X-Forwarded-Host' => 'untrusted.test, untrusted.test, internal.test',
        ]);
        self::assertSame('10.0.0.2', $request->getAttribute('client_ip'));
        self::assertSame('internal.test', $request->getUri()->getHost());
    }

    public function testOverlongChainIsIgnored(): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, [
            'X-Forwarded-For' => implode(',', array_fill(0, 129, '192.0.2.10')),
            'X-Forwarded-Host' => 'untrusted.test',
        ]);
        self::assertSame('10.0.0.1', $request->getAttribute('client_ip'));
        self::assertSame('internal.test', $request->getUri()->getHost());
    }

    public function testMisalignedMetadataIsIgnored(): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, [
            'X-Forwarded-For' => '192.0.2.10, 10.0.0.2',
            'X-Forwarded-Host' => 'untrusted.test, public.test, internal.test',
        ]);
        self::assertSame('192.0.2.10', $request->getAttribute('client_ip'));
        self::assertSame('internal.test', $request->getUri()->getHost());
    }

    public function testMalformedPortIsNotPartiallyParsed(): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, ['X-Forwarded-Port' => '443junk']);
        self::assertSame(8080, $request->getUri()->getPort());
    }

    public function testXForwardedListsAreAlignedAtTrustBoundary(): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, [
            'X-Forwarded-For' => '203.0.113.99, 192.0.2.10, 10.0.0.2',
            'X-Forwarded-Host' => 'untrusted.test, public.test, internal.test',
            'X-Forwarded-Proto' => 'http, https, http',
        ]);
        self::assertSame('192.0.2.10', $request->getAttribute('client_ip'));
        self::assertSame('https://public.test/', (string) $request->getUri());
    }

    public static function invalidForwarded(): iterable
    {
        yield 'missing value' => ['for='];
        yield 'missing equals' => ['for=192.0.2.10;broken'];
        yield 'duplicate directive' => ['for=192.0.2.10;FOR=203.0.113.99'];
        yield 'invalid directive name' => ['for=192.0.2.10;bad name=value'];
        yield 'unclosed quote' => ['for=192.0.2.10;ext="a,b'];
        yield 'incomplete quoted pair' => ['for=192.0.2.10;ext="last\\'];
        yield 'unescaped internal quote' => ['for=192.0.2.10;ext="a"b"c"'];
        yield 'malformed value' => ['for=192.0.2.10;ext=not a token'];
        yield 'invalid bracketed address' => ['for="[192.0.2.10]"'];
        yield 'invalid ipv6 port' => ['for="[2001:db8::10]:0"'];
        yield 'invalid ipv4 port' => ['for="192.0.2.10:65536"'];
        yield 'invalid node' => ['for=_hidden'];
        yield 'obfuscated node' => ['for=unknown'];
        yield 'missing node' => ['host=public.test'];
        yield 'empty element' => ['for=192.0.2.10,'];
    }

    #[DataProvider('invalidForwarded')]
    public function testMalformedForwardedCannotSelectHostOrFallbackToOtherFamily(string $header): void
    {
        $request = $this->processRequest(TrustedHeaders::All, [
            'Forwarded' => $header,
            'X-Forwarded-For' => '192.0.2.99',
            'X-Forwarded-Host' => 'untrusted.test',
        ]);
        self::assertSame('10.0.0.1', $request->getAttribute('client_ip'));
        self::assertSame('http://internal.test:8080/', (string) $request->getUri());
        self::assertFalse($request->hasHeader('Forwarded'));
        self::assertFalse($request->hasHeader('X-Forwarded-For'));
        self::assertFalse($request->hasHeader('X-Forwarded-Host'));
    }

    public function testForwardedDirectiveNamesAreCaseInsensitiveAndQuotedPairsAreDecoded(): void
    {
        $request = $this->processRequest(TrustedHeaders::Forwarded, [
            'Forwarded' => 'FOR="192.0.2.10:65535";HOST="[2001:db8::10]:1";PROTO=HTTPS;ext="a\"b,;=c";empty=""',
        ]);
        self::assertSame('192.0.2.10', $request->getAttribute('client_ip'));
        self::assertSame('https://[2001:db8::10]:1/', (string) $request->getUri());
        self::assertSame('[2001:db8::10]:1', $request->getHeaderLine('Host'));
    }

    public function testForwardedSizeAndHopLimitsAreInclusive(): void
    {
        $prefix = 'for=192.0.2.10;ext="';
        $allowed = $prefix . str_repeat('a', 16384 - strlen($prefix) - 1) . '"';
        self::assertSame(16384, strlen($allowed));
        self::assertSame('192.0.2.10', $this->processRequest(TrustedHeaders::Forwarded, ['Forwarded' => $allowed])->getAttribute('client_ip'));
        $denied = substr($allowed, 0, -1) . 'a"';
        self::assertSame('10.0.0.1', $this->processRequest(TrustedHeaders::Forwarded, ['Forwarded' => $denied])->getAttribute('client_ip'));
        foreach ([128 => '192.0.2.10', 129 => '10.0.0.1'] as $count => $expected) {
            $header = implode(',', array_fill(0, $count, 'for=192.0.2.10'));
            self::assertSame($expected, $this->processRequest(TrustedHeaders::Forwarded, ['Forwarded' => $header])->getAttribute('client_ip'));
        }
    }

    public function testXForwardedSizeAndHopLimitsAreInclusive(): void
    {
        $prefix = '192.0.2.10,';
        $suffix = '10.0.0.2';
        $allowed = $prefix . str_repeat(' ', 16384 - strlen($prefix) - strlen($suffix)) . $suffix;
        self::assertSame('192.0.2.10', $this->processRequest(TrustedHeaders::XForwarded, ['X-Forwarded-For' => $allowed])->getAttribute('client_ip'));
        self::assertSame('10.0.0.1', $this->processRequest(TrustedHeaders::XForwarded, ['X-Forwarded-For' => $allowed . ' ' . $suffix])->getAttribute('client_ip'));
        self::assertSame('192.0.2.10', $this->processRequest(TrustedHeaders::XForwarded, [
            'X-Forwarded-For' => implode(',', array_fill(0, 128, '192.0.2.10')),
        ])->getAttribute('client_ip'));
    }

    public function testForwardedByteLimitAppliesToTheCombinedHeaderValues(): void
    {
        $prefix = 'for=192.0.2.10;host="Public.Test:8443";proto=https;ext="';
        $last = 'for=10.0.0.2;host=internal.test;proto=http';
        $probe = (new Psr17Factory())->createServerRequest('GET', '/')
            ->withHeader('Forwarded', [$prefix . '"', $last]);
        $padding = 16384 - strlen($probe->getHeaderLine('Forwarded'));
        $first = $prefix . str_repeat('a', $padding);

        $atLimit = $this->processRequest(TrustedHeaders::Forwarded, ['Forwarded' => [$first . '"', $last]]);
        self::assertSame('192.0.2.10', $atLimit->getAttribute('client_ip'));
        self::assertSame('https://public.test:8443/', (string) $atLimit->getUri());

        $overLimit = $this->processRequest(TrustedHeaders::Forwarded, ['Forwarded' => [$first . 'a"', $last]]);
        self::assertSame('10.0.0.1', $overLimit->getAttribute('client_ip'));
        self::assertSame('http://internal.test:8080/', (string) $overLimit->getUri());
    }

    #[DataProvider('overBudgetForwardedFields')]
    public function testAnOverBudgetHeaderIsRejectedBeforeConcatenatingItsValues(array $fields): void
    {
        $factory = new Psr17Factory();
        $handler = $this->createStub(RequestHandlerInterface::class);
        $handler->method('handle')->willReturn($factory->createResponse(204));
        $request = $this->createMock(ServerRequestInterface::class);
        $request->method('getServerParams')->willReturn(['REMOTE_ADDR' => '10.0.0.1']);
        $request->method('hasHeader')->willReturnCallback(static fn (string $name): bool => $name === 'Forwarded');
        $request->expects(self::once())->method('getHeader')->with('Forwarded')->willReturn($fields);
        $request->expects(self::never())->method('getHeaderLine');
        $request->expects(self::once())->method('withAttribute')->with('client_ip', '10.0.0.1')->willReturnSelf();
        $request->expects(self::once())->method('withoutHeader')->with('Forwarded')->willReturnSelf();

        $proxy = new TrustedProxyMiddleware(new TrustedProxyConfiguration(['10.0.0.0/8'], TrustedHeaders::Forwarded));
        self::assertSame(204, $proxy->process($request, $handler)->getStatusCode());
    }

    /** @return iterable<string,array{list<string>}> */
    public static function overBudgetForwardedFields(): iterable
    {
        yield 'single field' => [[str_repeat('a', 16385)]];
        yield 'comma exhausts the remaining budget' => [[str_repeat('a', 16383), 'b']];
        yield 'multiple commas consume the budget' => [[str_repeat('a', 16381), 'b', 'c']];
    }

    public function testAllTrustedForwardedHopsUseTheEarliestHopAndItsAuthority(): void
    {
        $request = $this->processRequest(TrustedHeaders::Forwarded, [
            'Forwarded' => 'for=10.0.0.2;proto=https;host="public.test:8443", '
                . 'for=10.0.0.3;proto=http;host=internal.test, for=10.0.0.4;proto=http;host=near.test',
        ]);
        self::assertSame('10.0.0.2', $request->getAttribute('client_ip'));
        self::assertSame('https://public.test:8443/', (string) $request->getUri());
    }

    public function testPortOnlyMetadataChangesAnOtherwiseUnmodifiedUri(): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, ['X-Forwarded-Port' => '8443']);
        self::assertSame('10.0.0.1', $request->getAttribute('client_ip'));
        self::assertSame('http://internal.test:8443/', (string) $request->getUri());
        self::assertSame('internal.test:8443', $request->getHeaderLine('Host'));
    }

    #[DataProvider('forwardedIpv6NodePorts')]
    public function testForwardedIpv6NodeRecognizesOptionalPorts(string $port, bool $valid): void
    {
        $header = 'for="[2001:DB8::a]' . $port . '";host=public.test;proto=https';
        $request = $this->processRequest(TrustedHeaders::Forwarded, ['Forwarded' => $header]);

        self::assertSame($valid ? '2001:db8::a' : '10.0.0.1', $request->getAttribute('client_ip'));
        self::assertSame($valid ? 'https://public.test/' : 'http://internal.test:8080/', (string) $request->getUri());
    }

    /** @return iterable<string, array{string, bool}> */
    public static function forwardedIpv6NodePorts(): iterable
    {
        yield 'no port' => ['', true];
        yield 'minimum port with leading zeros' => [':00001', true];
        yield 'maximum port' => [':65535', true];
        yield 'obfuscated port' => [':_edge-1', true];
        yield 'zero port' => [':0', false];
        yield 'out of range' => [':65536', false];
        yield 'overlong decimal port' => [':000001', false];
    }

    public function testForwardedQuotedPairsAndHorizontalTabsAreAcceptedTogether(): void
    {
        $header = 'for="192.0.2.10:1";host="Public\.Test";proto="HTTPS";ext="note' . "\t" . '9"';
        $request = $this->processRequest(TrustedHeaders::Forwarded, ['Forwarded' => $header]);

        self::assertSame('192.0.2.10', $request->getAttribute('client_ip'));
        self::assertSame('https://public.test/', (string) $request->getUri());
    }

    public function testQuotedExtensionAllowsSpacesAndVisiblePunctuation(): void
    {
        $request = $this->processRequest(TrustedHeaders::Forwarded, [
            'Forwarded' => 'for=192.0.2.10;host=public.test;proto=https;ext="edge ~ west"',
        ]);

        self::assertSame('192.0.2.10', $request->getAttribute('client_ip'));
        self::assertSame('https://public.test/', (string) $request->getUri());
    }

    public function testPrivateTrustDoesNotDiscardExplicitProxies(): void
    {
        $config = new TrustedProxyConfiguration(['192.0.2.10', '192.0.2.11'], TrustedHeaders::XForwarded, true);
        self::assertSame(['192.0.2.10', '192.0.2.11'], array_slice($config->effectiveProxies(), 0, 2));

        $headers = ['X-Forwarded-For' => '198.51.100.55'];
        foreach (['192.0.2.10', '192.0.2.11', '10.0.0.1'] as $peer) {
            $request = $this->processRequest(TrustedHeaders::XForwarded, $headers, $peer, $config);
            self::assertSame('198.51.100.55', $request->getAttribute('client_ip'));
        }
    }

    public static function networks(): iterable
    {
        yield 'ipv4 partial byte inside' => [['192.0.2.0/31'], '192.0.2.1', true];
        yield 'ipv4 partial byte outside' => [['192.0.2.0/31'], '192.0.2.2', false];
        yield 'ipv6 partial byte inside' => [['2001:db8::/33'], '2001:db8:7fff::1', true];
        yield 'ipv6 partial byte outside' => [['2001:db8::/33'], '2001:db8:8000::1', false];
        yield 'ipv6 mapped network' => [['::ffff:c000:200/120'], '192.0.2.1', true];
        yield 'ipv6 mapped network outside' => [['::ffff:c000:200/120'], '192.0.3.1', false];
        yield 'IPv4 zero mask' => [['0.0.0.0/0'], '203.0.113.1', true];
        yield 'IPv6 exact' => [['2001:db8::1/128'], '2001:db8::2', false];
        yield 'distinct family' => [['2001:db8::/32'], '192.0.2.1', false];
        yield 'no proxies' => [[], '10.0.0.1', false];
    }

    #[DataProvider('networks')]
    public function testNetworkBoundaryUsesBinaryPrefix(array $networks, string $peer, bool $trusted): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, [
            'X-Forwarded-For' => '198.51.100.10',
            'X-Forwarded-Host' => 'public.test',
        ], $peer, new TrustedProxyConfiguration($networks));
        self::assertSame($trusted ? '198.51.100.10' : $peer, $request->getAttribute('client_ip'));
        self::assertSame($trusted ? 'public.test' : 'internal.test', $request->getUri()->getHost());
    }

    public static function mappedNetworks(): iterable
    {
        yield 'mapped peer and v4 host' => [['192.0.2.1'], '::ffff:c000:201', '192.0.2.1', true];
        yield 'mapped host and v4 peer' => [['::ffff:192.0.2.1'], '192.0.2.1', '192.0.2.1', true];
        yield 'mapped host outside' => [['::ffff:192.0.2.1/128'], '::ffff:c000:202', '192.0.2.2', false];
        yield 'mapped /96 becomes v4 /0' => [['::ffff:192.0.2.1/96'], '203.0.113.7', '203.0.113.7', true];
        yield 'mapped /96 does not trust native v6' => [['::ffff:192.0.2.1/96'], '::1', '::1', false];
        yield 'mapped /95 does not trust v4' => [['::ffff:192.0.2.1/95'], '192.0.2.1', '192.0.2.1', false];
        yield 'mapped /95 does not trust mapped peers' => [['::ffff:192.0.2.1/95'], '::ffff:192.0.2.1', '192.0.2.1', false];
        yield 'mapped /95 still trusts matching native v6' => [['::ffff:192.0.2.1/95'], '::fffe:c000:201', '::fffe:c000:201', true];
        yield 'native v6 /0 does not trust mapped peers' => [['::/0'], '::ffff:192.0.2.1', '192.0.2.1', false];
        yield 'native v6 /0 trusts native peer' => [['::/0'], '2001:db8::1', '2001:db8::1', true];
        yield 'compatible IPv6 is not mapped' => [['192.0.2.0/24'], '::c000:201', '::192.0.2.1', false];
        yield 'host bits cleared' => [['192.0.2.129/25'], '192.0.2.255', '192.0.2.255', true];
    }

    #[DataProvider('mappedNetworks')]
    public function testMappedNetworksPreserveTrustBoundary(array $networks, string $peer, string $normalized, bool $trusted): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, [
            'X-Forwarded-For' => '198.51.100.10',
            'X-Forwarded-Host' => 'public.test',
        ], $peer, new TrustedProxyConfiguration($networks));
        self::assertSame($trusted ? '198.51.100.10' : $normalized, $request->getAttribute('client_ip'));
        self::assertSame($trusted ? 'public.test' : 'internal.test', $request->getUri()->getHost());
        self::assertFalse($request->hasHeader('X-Forwarded-For'));
    }

    public function testInvalidPeerCannotAcquireTrustThroughAddressNormalization(): void
    {
        foreach ([' 192.0.2.1', '192.0.2.1 ', "192.0.2.1\0", "192.0.2.1\n", '192.000.2.1', '192.0.2.1/32', 'fe80::1%eth0', '[::1]'] as $peer) {
            $request = $this->processRequest(TrustedHeaders::XForwarded, [
                'X-Forwarded-For' => '198.51.100.10',
                'X-Forwarded-Host' => 'public.test',
            ], $peer, new TrustedProxyConfiguration(['0.0.0.0/0', '::/0']));
            self::assertSame('', $request->getAttribute('client_ip'), $peer);
            self::assertSame('internal.test', $request->getUri()->getHost());
            self::assertFalse($request->hasHeader('X-Forwarded-Host'));
        }
    }

    public function testConfigurationKeepsOriginalEntriesAndStrictValidation(): void
    {
        $input = ['2001:DB8::7/64', '192.0.2.123/24', '::ffff:192.0.2.1/120'];
        $configuration = new TrustedProxyConfiguration($input);
        self::assertSame($input, $configuration->trustedProxies);
        self::assertSame($input, $configuration->effectiveProxies());
    }

    public static function invalidNetworks(): iterable
    {
        foreach ([null, 42, [], 'invalid', 'bad/24', '192.0.2.0/33', '192.0.2.0/-1', '192.0.2.0/01', '192.0.2.0/24x', '2001:db8::/129', '192.0.2.0/', ' 192.0.2.1', '::/01', '::/1e2', "::/1\0", 'fe80::1%eth0/64', '192.0.2.1/255.255.255.0'] as $entry) {
            yield [$entry];
        }
    }

    #[DataProvider('invalidNetworks')]
    public function testInvalidConfigurationFailsBeforeProcessing(mixed $entry): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new TrustedProxyConfiguration([$entry]);
    }

    public function testPrivateRangesAreOptInAndAllTrustedChainUsesEarliestNode(): void
    {
        $request = $this->processRequest(TrustedHeaders::All, [
            'X-Forwarded-For' => '10.0.0.2, 10.0.0.3',
            'X-Forwarded-Host' => 'public.test',
            'X-Forwarded-Proto' => 'HTTPS',
            'X-Forwarded-Port' => '443',
        ], '10.0.0.1', new TrustedProxyConfiguration(trustedHeaders: TrustedHeaders::All, trustPrivateNetworks: true));
        self::assertSame('10.0.0.2', $request->getAttribute('client_ip'));
        self::assertSame('https://public.test/', (string) $request->getUri());
        foreach (['X-Forwarded-For', 'X-Forwarded-Host', 'X-Forwarded-Proto', 'X-Forwarded-Port'] as $header) {
            self::assertFalse($request->hasHeader($header));
        }
    }

    public static function invalidAuthorities(): iterable
    {
        foreach (['user@public.test', 'public.test:0', 'public.test:65536', 'public.test:443x', '[192.0.2.1]', '[2001:db8::1]junk', 'bad host', ''] as $authority) {
            yield [$authority];
        }
    }

    #[DataProvider('invalidAuthorities')]
    public function testInvalidAuthorityDoesNotChangeUri(string $authority): void
    {
        $request = $this->processRequest(TrustedHeaders::XForwarded, [
            'X-Forwarded-Host' => $authority,
            'X-Forwarded-Proto' => 'ftp',
        ]);
        self::assertSame('http://internal.test:8080/', (string) $request->getUri());
    }

    /** @param array<string, string|list<string>> $headers */
    private function processRequest(TrustedHeaders $format, array $headers, ?string $peer = '10.0.0.1', ?TrustedProxyConfiguration $config = null): ServerRequestInterface
    {
        $factory = new Psr17Factory();
        $request = $factory->createServerRequest('GET', 'http://internal.test:8080/', $peer === null ? [] : ['REMOTE_ADDR' => $peer]);
        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }
        $handler = new class implements RequestHandlerInterface {
            public ?ServerRequestInterface $request = null;
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->request = $request;
                return (new Psr17Factory())->createResponse(204);
            }
        };
        $middleware = new TrustedProxyMiddleware($config ?? new TrustedProxyConfiguration(['10.0.0.0/8', '2001:db8::1'], $format));
        self::assertSame(204, $middleware->process($request, $handler)->getStatusCode());
        self::assertNotNull($handler->request);
        return $handler->request;
    }
}
