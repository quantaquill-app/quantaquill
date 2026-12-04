pragma circom 2.1.6;
// Quantaquill holder pass.
// Proves: "I know a secret whose pass key is a leaf of the holder tree with this root",
// without revealing which leaf. The pass key is the low 160 bits of Poseidon(secret), which is
// exactly the address the holder sent 0 QUILL to when registering.
// nullifier = Poseidon(secret, scope): the same holder gets the same nullifier for the same scope.
include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/bitify.circom";

template QuillPass(D) {
    signal input secret;
    signal input path[D];
    signal input idx[D];
    signal input scope;
    signal input message;
    signal output root;
    signal output nullifier;

    component c = Poseidon(1);
    c.inputs[0] <== secret;
    component bits = Num2Bits_strict();
    bits.in <== c.out;
    component low = Bits2Num(160);
    for (var i = 0; i < 160; i++) low.in[i] <== bits.out[i];

    signal cur[D + 1];
    signal l[D];
    signal r[D];
    component h[D];
    cur[0] <== low.out;
    for (var i = 0; i < D; i++) {
        idx[i] * (1 - idx[i]) === 0;
        l[i] <== cur[i] + idx[i] * (path[i] - cur[i]);
        r[i] <== path[i] + cur[i] - l[i];
        h[i] = Poseidon(2);
        h[i].inputs[0] <== l[i];
        h[i].inputs[1] <== r[i];
        cur[i + 1] <== h[i].out;
    }
    root <== cur[D];

    component n = Poseidon(2);
    n.inputs[0] <== secret;
    n.inputs[1] <== scope;
    nullifier <== n.out;

    signal msq;
    msq <== message * message; // binds the message to the proof
}

component main {public [scope, message]} = QuillPass(16);
