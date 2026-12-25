<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/DomScan.php';

use DomScan\Client;

function assertTrue(bool $condition, string $message): void
{
    if (!$condition) {
        fwrite(STDERR, "FAIL: {$message}\n");
        exit(1);
    }
}

// 1. __debugInfo redacts API key
$client = new Client(apiKey: 'dsk_super_secret');
$dumped = print_r($client, true);
assertTrue(!str_contains($dumped, 'dsk_super_secret'), 'print_r must redact apiKey');
assertTrue(str_contains($dumped, '[REDACTED]'), 'print_r must include [REDACTED]');

// 2. Rejects non-HTTP baseUrl and CRLF headers
foreach (['file:///etc/passwd', 'ftp://example.com', 'not-a-url'] as $badUrl) {
    $threw = false;
    try {
        new Client(apiKey: 'dsk_test', baseUrl: $badUrl);
    } catch (Throwable) {
        $threw = true;
    }
    assertTrue($threw, "Expected invalid baseUrl to throw: {$badUrl}");
}

$crlfThrew = false;
try {
    new Client(apiKey: "dsk_test\r\nX-Evil: 1");
} catch (Throwable) {
    $crlfThrew = true;
}
assertTrue($crlfThrew, 'Expected CRLF apiKey to throw');

// 3. Rejects path traversal and empty path params
foreach (['', '.', '..', '../credits', "com\\credits", "com\r\nX-Injected: 1"] as $malicious) {
    $threw = false;
    try {
        $client->domain()->getTldDetail(['tld' => $malicious]);
    } catch (Throwable) {
        $threw = true;
    }
    assertTrue($threw, "Expected malicious path param to throw: " . json_encode($malicious));
}

// 4. Associative array & null list query serialization
$refSerialize = new ReflectionMethod(Client::class, 'serializeQueryValue');
assertTrue(
    $refSerialize->invoke($client, ['com', null, 'io']) === 'com,io',
    'List query value must skip null items'
);
assertTrue(
    $refSerialize->invoke($client, ['a' => 1, 'b' => 'two']) === '{"a":1,"b":"two"}',
    'Associative array query value must JSON-encode instead of dropping keys'
);

// 5. Content-Type aware decodePayload (plain text "123" stays string, application/problem+json decodes)
$refDecode = new ReflectionMethod(Client::class, 'decodePayload');
assertTrue(
    $refDecode->invoke($client, '123', 'text/plain') === '123',
    'Plain text numeric body must not be coerced to int'
);
$problem = $refDecode->invoke($client, '{"error":{"code":"INSUFFICIENT_CREDITS"}}', 'Application/Problem+JSON');
assertTrue(
    is_array($problem) && ($problem['error']['code'] ?? null) === 'INSUFFICIENT_CREDITS',
    'application/problem+json must decode as associative array'
);

echo "PHP SDK tests passed.\n";
