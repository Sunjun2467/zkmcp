pragma circom 2.1.6;

include "circomlib/circuits/poseidon.circom";  // compile with -l <repo>/node_modules

// found = number of list entries equal to value (constrained to 1 by the caller)
template InList(N) {
    signal input value;
    signal input list[N];
    signal output found;

    signal isEqual[N];
    signal partialSum[N + 1];
    partialSum[0] <== 0;

    component eq[N];
    for (var i = 0; i < N; i++) {
        eq[i] = IsEqual();
        eq[i].in[0] <== value;
        eq[i].in[1] <== list[i];
        isEqual[i] <== eq[i].out;
        partialSum[i + 1] <== partialSum[i] + isEqual[i];
    }
    found <== partialSum[N];
}

template IsEqual() {
    signal input in[2];
    signal output out;

    signal diff;
    diff <== in[0] - in[1];

    signal inv;
    inv <-- diff != 0 ? 1 / diff : 0;
    out <== 1 - diff * inv;
    diff * out === 0;
}

template PredicateCheck(MaxOps, MaxTables) {
    // Public: argument
    signal input arg_op;
    signal input arg_table;
    signal input arg_where_col;
    signal input arg_where_val;

    // Private: sub-credential scope
    signal input allowed_ops[MaxOps];
    signal input allowed_tables[MaxTables];
    signal input allowed_row_filter_col;
    signal input allowed_tenant_id;

    // Public OUTPUTS: commitments to credential values.
    // Server compares these with hashes recomputed from the parsed sub-credential.
    signal output hash_allowed_ops;
    signal output hash_allowed_tables;
    signal output hash_allowed_row_filter_col;
    signal output hash_allowed_tenant_id;

    // Check 1: op is allowed
    component opCheck = InList(MaxOps);
    opCheck.value <== arg_op;
    for (var i = 0; i < MaxOps; i++) {
        opCheck.list[i] <== allowed_ops[i];
    }
    opCheck.found === 1;

    // Check 2: table is allowed
    component tableCheck = InList(MaxTables);
    tableCheck.value <== arg_table;
    for (var i = 0; i < MaxTables; i++) {
        tableCheck.list[i] <== allowed_tables[i];
    }
    tableCheck.found === 1;

    // Check 3: WHERE column matches required row_filter column
    arg_where_col === allowed_row_filter_col;

    // Check 4: WHERE value matches credential's tenant_id
    arg_where_val === allowed_tenant_id;

    // Commitments: Poseidon hash of each private input group.
    component hasher_ops = Poseidon(MaxOps);
    for (var i = 0; i < MaxOps; i++) {
        hasher_ops.inputs[i] <== allowed_ops[i];
    }
    hash_allowed_ops <== hasher_ops.out;

    component hasher_tables = Poseidon(MaxTables);
    for (var i = 0; i < MaxTables; i++) {
        hasher_tables.inputs[i] <== allowed_tables[i];
    }
    hash_allowed_tables <== hasher_tables.out;

    component hasher_col = Poseidon(1);
    hasher_col.inputs[0] <== allowed_row_filter_col;
    hash_allowed_row_filter_col <== hasher_col.out;

    component hasher_tenant = Poseidon(1);
    hasher_tenant.inputs[0] <== allowed_tenant_id;
    hash_allowed_tenant_id <== hasher_tenant.out;
}

component main {public [arg_op, arg_table, arg_where_col, arg_where_val]} = PredicateCheck(4, 4);
