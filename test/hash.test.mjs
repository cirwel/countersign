import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'node:test';
import {
    AccountAddress,
    DataBlob,
    SequenceNumber,
    Transaction,
    TransactionExpiry,
    buildBasicAccountSigner,
    getAccountTransactionHash as legacyAccountTransactionHash,
} from '@concordium/web-sdk';
import { blockItemHashHex } from '../src/chain.mjs';

const OWNER = AccountAddress.fromBase58('4NAnnhZUSYiyJLM9k6H7dVPn1uuPGStu2LZEety7zmp1LBYw41');
const SPONSOR = AccountAddress.fromBase58('3N5B9S9XTcrEXehZcKGiU8KKdrYK9innyEwahRbTRe2DnCTBRS');
const KEY_A = '11'.repeat(32);
const KEY_B = '22'.repeat(32);

function registerDataBuilder() {
    return Transaction.registerData({ data: new DataBlob(Buffer.from('countersign')) }).addMetadata({
        sender: OWNER,
        nonce: SequenceNumber.create(7),
        expiry: TransactionExpiry.fromEpochSeconds(2000000000n),
    });
}

// The node hashes the whole block item, kind byte included. The SDK's legacy helper builds that
// serialization independently of Transaction.serializeBlockItem, so agreeing with it is a real
// check, unlike a mock node that hashes with the function under test.
test('blockItemHashHex matches the SDK legacy block-item hash for a v0 transaction', async () => {
    const signed = await Transaction.signAndFinalize(registerDataBuilder().build(), buildBasicAccountSigner(KEY_A));
    assert.equal(signed.version, 0);
    assert.equal(Transaction.serializeBlockItem(signed)[0], 0, 'v0 block-item kind byte');
    const legacy = legacyAccountTransactionHash(Transaction.toLegacyAccountTransaction(signed), signed.signature);
    assert.equal(blockItemHashHex(signed), legacy);
    // The helper it replaces leaves out the kind byte and so differs from what a node reports.
    const withoutKind = Buffer.from(Transaction.getAccountTransactionHash(signed)).toString('hex');
    assert.notEqual(withoutKind, legacy);
});

test('blockItemHashHex hashes a sponsored v1 transaction with kind byte 3 and both signatures', async () => {
    const unsigned = registerDataBuilder().addSponsor(SPONSOR).build();
    const signed = await Transaction.sign(unsigned, buildBasicAccountSigner(KEY_A));
    const finalized = Transaction.finalize(await Transaction.sponsor(signed, buildBasicAccountSigner(KEY_B)));
    assert.equal(finalized.version, 1);
    const bytes = Transaction.serializeBlockItem(finalized);
    assert.equal(bytes[0], 3, 'v1 block-item kind byte');
    assert.equal(blockItemHashHex(finalized), crypto.createHash('sha256').update(bytes).digest('hex'));
    // A different sponsor signature must change the hash: the sponsor's signature is part of the item.
    const other = Transaction.finalize(
        await Transaction.sponsor(
            await Transaction.sign(registerDataBuilder().addSponsor(SPONSOR).build(), buildBasicAccountSigner(KEY_A)),
            buildBasicAccountSigner('33'.repeat(32)),
        ),
    );
    assert.notEqual(blockItemHashHex(other), blockItemHashHex(finalized));
});
