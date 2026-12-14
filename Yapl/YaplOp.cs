namespace YaplDis.Yapl;

/// <summary>
/// Operand validation classes matching httpd's opcode descriptor table.
/// </summary>
public enum YaplOperandType : uint
{
    None = 0,
    ImmediateOrArg = 1,
    StringIndex = 2,
    LocalIndex = 3,
    CodeOffset = 4,
}

/// <summary>
/// YAPL virtual machine opcodes (0..47). Opcode 48 (LABEL) is a compiler-only pseudo-op
/// outside httpd's VM dispatch table.
/// </summary>
public enum YaplOp : byte
{
    /// <summary>Push unsigned 32-bit constant integer.</summary>
    LDCI = 0,
    /// <summary>Push constant string from string pool.</summary>
    LDCS = 1,
    /// <summary>Push value of local variable locals[idx].</summary>
    LDL = 2,
    /// <summary>Push value of global variable by name (also handles magic _FILE, _FRAME, _FUNCTION).</summary>
    LDG = 3,
    /// <summary>Push value of 0-based function argument arg_idx (past MBP), or "" if out of range.</summary>
    LDA = 4,
    /// <summary>Push address/reference (type 4) of local variable locals[idx].</summary>
    ADL = 5,
    /// <summary>Push node reference (type 5) of global variable by name, creating it as "" if missing.</summary>
    ADG = 6,
    /// <summary>Push address/reference (type 4) of 0-based function argument arg_idx, or empty node if out of range.</summary>
    ADA = 7,
    /// <summary>Array Access Element: pop arr_ref (top) and integer index (below); push node ref to arr[idx].</summary>
    AAE = 8,
    /// <summary>Like AAE, promoting scalar variable to node list and creating missing elements up to idx.</summary>
    AAEW = 9,
    /// <summary>Array/Map Member Element: pop arr_ref (top) and string key (below); push node ref to arr[key].</summary>
    AME = 10,
    /// <summary>Like AME, promoting scalar variable to node list and creating missing key if not found.</summary>
    AMEW = 11,
    /// <summary>Dereference variable ref (type 4) or node ref (type 5) on top of stack, replacing it with its value.</summary>
    LDI = 12,
    /// <summary>Dynamic lookup using locals[idx]: numeric -> load argument n; string -> load global variable by name.</summary>
    LDN = 13,
    /// <summary>Pop node ref (type 5) and push its string key (or "" if none/non-node).</summary>
    LDK = 14,
    /// <summary>Pop location (top), then value (below), and store value into location.</summary>
    STO = 15,
    /// <summary>Like STO, but pushes the stored value back onto the stack.</summary>
    STK = 16,
    /// <summary>Discard top value from stack.</summary>
    POP = 17,
    /// <summary>Unconditional jump to absolute bytecode offset.</summary>
    J = 18,
    /// <summary>Pop value and jump to absolute bytecode offset if falsy (0, "", or "0").</summary>
    BZ = 19,
    /// <summary>Pop two values and jump to absolute bytecode offset if not equal.</summary>
    BNE = 20,
    /// <summary>Call builtin ("mod:fn") or YAPL function ("mod.fn") named by stringPool[str_idx].</summary>
    CALL = 21,
    /// <summary>Pop return value, unwind stack frame back to MBP, and push return value onto caller stack.</summary>
    RET = 22,
    /// <summary>Push a base-pointer frame marker (type 1) onto the stack before pushing call arguments.</summary>
    MBP = 23,
    /// <summary>Stop VM at top-level frame, or finish template sub-frame (pushing captured output for tpl:read/cacheread).</summary>
    HALT = 24,
    /// <summary>Integer a + b if both parse as base-10 ints; otherwise string concatenation.</summary>
    ADD = 25,
    /// <summary>Integer a - b if both parse as base-10 ints; otherwise remove first occurrence of substring b from a.</summary>
    SUB = 26,
    /// <summary>Integer a * b.</summary>
    MUL = 27,
    /// <summary>Integer a / b (returns 0 on divide-by-zero).</summary>
    DIV = 28,
    /// <summary>Integer a % b.</summary>
    MOD = 29,
    /// <summary>Increment locals[idx] by 1 if numeric; otherwise append '1' to its string value.</summary>
    INCL = 30,
    /// <summary>Unimplemented no-op in httpd VM (use math:and).</summary>
    BAND = 31,
    /// <summary>Unimplemented no-op in httpd VM (use math:or).</summary>
    BOR = 32,
    /// <summary>Unimplemented no-op in httpd VM (use math:not).</summary>
    BNOT = 33,
    /// <summary>Logical AND (!isZero(a) &amp;&amp; !isZero(b)), pushes 0 or 1.</summary>
    LAND = 34,
    /// <summary>Logical OR (!isZero(a) || !isZero(b)), pushes 0 or 1.</summary>
    LOR = 35,
    /// <summary>Logical NOT (isZero(a)), pushes 0 or 1.</summary>
    LNOT = 36,
    /// <summary>Compare equal (numeric if both parse as int, else strcmp).</summary>
    CEQ = 37,
    /// <summary>Compare not equal (numeric if both parse as int, else strcmp).</summary>
    CNE = 38,
    /// <summary>Compare greater than (numeric if both parse as int; else substring containment strstr(a, b) != NULL).</summary>
    CGT = 39,
    /// <summary>Compare greater than or equal (numeric if both parse as int; else substring containment strstr(a, b) != NULL).</summary>
    CGE = 40,
    /// <summary>Compare less than (numeric if both parse as int; else substring containment strstr(b, a) != NULL).</summary>
    CLT = 41,
    /// <summary>Compare less than or equal (numeric if both parse as int; else substring containment strstr(b, a) != NULL).</summary>
    CLE = 42,
    /// <summary>Fast-path builtin call to str:print.</summary>
    STR_PRI = 43,
    /// <summary>Fast-path builtin call to str:get.</summary>
    STR_GET = 44,
    /// <summary>Fast-path call to tpl:source (renders template to current output stream).</summary>
    TPL_SRC = 45,
    /// <summary>Fast-path call to tpl:read (renders template into memory buffer and returns string).</summary>
    TPL_READ = 46,
    /// <summary>Pop string value from stack and call the named builtin/YAPL function.</summary>
    CALLD = 47,
}

public readonly record struct YaplOpDescriptor(string Mnemonic, YaplOperandType OperandType);

public static class YaplOpInfo
{
    public const int MaxOpcode = (int)YaplOp.CALLD;

    private static readonly YaplOpDescriptor[] Table =
    [
        new("LDCI", YaplOperandType.ImmediateOrArg),
        new("LDCS", YaplOperandType.StringIndex),
        new("LDL", YaplOperandType.LocalIndex),
        new("LDG", YaplOperandType.StringIndex),
        new("LDA", YaplOperandType.ImmediateOrArg),
        new("ADL", YaplOperandType.LocalIndex),
        new("ADG", YaplOperandType.StringIndex),
        new("ADA", YaplOperandType.ImmediateOrArg),
        new("AAE", YaplOperandType.None),
        new("AAEW", YaplOperandType.None),
        new("AME", YaplOperandType.None),
        new("AMEW", YaplOperandType.None),
        new("LDI", YaplOperandType.None),
        new("LDN", YaplOperandType.LocalIndex),
        new("LDK", YaplOperandType.None),
        new("STO", YaplOperandType.None),
        new("STK", YaplOperandType.None),
        new("POP", YaplOperandType.None),
        new("J", YaplOperandType.CodeOffset),
        new("BZ", YaplOperandType.CodeOffset),
        new("BNE", YaplOperandType.CodeOffset),
        new("CALL", YaplOperandType.StringIndex),
        new("RET", YaplOperandType.None),
        new("MBP", YaplOperandType.None),
        new("HALT", YaplOperandType.None),
        new("ADD", YaplOperandType.None),
        new("SUB", YaplOperandType.None),
        new("MUL", YaplOperandType.None),
        new("DIV", YaplOperandType.None),
        new("MOD", YaplOperandType.None),
        new("INCL", YaplOperandType.LocalIndex),
        new("BAND", YaplOperandType.None),
        new("BOR", YaplOperandType.None),
        new("BNOT", YaplOperandType.None),
        new("LAND", YaplOperandType.None),
        new("LOR", YaplOperandType.None),
        new("LNOT", YaplOperandType.None),
        new("CEQ", YaplOperandType.None),
        new("CNE", YaplOperandType.None),
        new("CGT", YaplOperandType.None),
        new("CGE", YaplOperandType.None),
        new("CLT", YaplOperandType.None),
        new("CLE", YaplOperandType.None),
        new("STR_PRI", YaplOperandType.None),
        new("STR_GET", YaplOperandType.None),
        new("TPL_SRC", YaplOperandType.None),
        new("TPL_READ", YaplOperandType.None),
        new("CALLD", YaplOperandType.None),
    ];

    public static YaplOpDescriptor Get(YaplOp op) => Table[(int)op];

    public static bool IsBranch(YaplOp op) => op is YaplOp.J or YaplOp.BZ or YaplOp.BNE;
}
