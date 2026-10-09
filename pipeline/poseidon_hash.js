// Compute Poseidon hash(es) matching circomlib.
//
// Two usage modes:
//   Single:  node poseidon_hash.js '[1,0,0,0]'
//            → outputs a single decimal string
//
//   Batch:   node poseidon_hash.js --batch '[[1,0,0,0],[1,0,0,0],[1],[100]]'
//            → outputs a JSON array of decimal strings, one per input
//
// The batch mode amortizes buildPoseidon() cost across multiple hashes.

const { buildPoseidon } = require("circomlibjs");

async function main() {
    if (process.argv.length < 3) {
        console.error("Usage: node poseidon_hash.js [--batch] '<JSON>'");
        process.exit(1);
    }

    const isBatch = process.argv[2] === "--batch";
    const jsonArg = isBatch ? process.argv[3] : process.argv[2];
    const parsed = JSON.parse(jsonArg);

    const poseidon = await buildPoseidon();
    const F = poseidon.F;

    if (isBatch) {
        // parsed = array of input arrays
        const results = parsed.map(inputs => {
            const h = poseidon(inputs.map(x => BigInt(x)));
            return F.toObject(h).toString();
        });
        console.log(JSON.stringify(results));
    } else {
        // parsed = single input array
        const h = poseidon(parsed.map(x => BigInt(x)));
        console.log(F.toObject(h).toString());
    }
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
