<?php

declare(strict_types=1);

use SecureDrop\Crypto;

require __DIR__ . '/../vendor/autoload.php';

$identity = Crypto::newServerIdentity();
$reviewerPub = base64_decode((string) getenv('REVIEWER_BOX_PUBLIC'));
$sealed = Crypto::sealForReviewer((string) file_get_contents('php://input'), $reviewerPub);
$receipt = hash('sha256', $sealed);
header('X-Receipt-Signature: ' . base64_encode(Crypto::signReceipt($receipt, $identity['sign'])));
file_put_contents('/var/drop/' . $receipt, Crypto::encryptAtRest($sealed, base64_decode((string) getenv('DROP_KEY'))));
