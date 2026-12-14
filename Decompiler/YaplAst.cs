using YaplDis.Yapl;

namespace YaplDis.Decompiler;

public enum UnaryOp
{
    LogicalNot,
    BitwiseNot,
    Negate,
}

public enum BinaryOp
{
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    LogicalAnd,
    LogicalOr,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

public abstract record Expr;

public sealed record IntLiteralExpr(long Value) : Expr;
public sealed record StringLiteralExpr(string Value) : Expr;
public sealed record LocalVarExpr(int Index) : Expr;
public sealed record ArgVarExpr(int Index) : Expr;
public sealed record GlobalVarExpr(string Name) : Expr;
public sealed record DynamicVarExpr(int LocalIndex) : Expr;
public sealed record IndexExpr(Expr Target, Expr Index, bool IsMap, bool CreateOnWrite) : Expr;
public sealed record KeyOfExpr(Expr Target) : Expr;
public sealed record UnaryExpr(UnaryOp Op, Expr Operand) : Expr;
public sealed record BinaryExpr(BinaryOp Op, Expr Left, Expr Right) : Expr;
public sealed record CallExpr(string Target, IReadOnlyList<Expr> Arguments) : Expr;
public sealed record DynamicCallExpr(Expr Target, IReadOnlyList<Expr> Arguments) : Expr;
public sealed record AssignExpr(Expr Target, Expr Value) : Expr;
public sealed record TernaryExpr(Expr Condition, Expr ThenExpr, Expr ElseExpr) : Expr;

public abstract record Stmt;

public sealed record AssignStmt(Expr Target, Expr Value) : Stmt;
public sealed record IncrementStmt(int LocalIndex) : Stmt;
public sealed record ExprStmt(Expr Expression) : Stmt;
public sealed record ReturnStmt(Expr? Value) : Stmt;
public sealed record HaltStmt() : Stmt;
public sealed record IfStmt(Expr Condition, IReadOnlyList<Stmt> ThenBody, IReadOnlyList<Stmt> ElseBody) : Stmt;
public sealed record WhileStmt(Expr Condition, IReadOnlyList<Stmt> Body) : Stmt;
public sealed record ForStmt(Stmt? Init, Expr Condition, Stmt? Step, IReadOnlyList<Stmt> Body) : Stmt;
public sealed record SwitchCase(IReadOnlyList<Expr> Values, IReadOnlyList<Stmt> Body);
public sealed record SwitchStmt(Expr Subject, IReadOnlyList<SwitchCase> Cases, IReadOnlyList<Stmt>? DefaultBody) : Stmt;
public sealed record BreakStmt() : Stmt;
public sealed record ContinueStmt() : Stmt;
public sealed record LabelStmt(int Pc) : Stmt;
public sealed record GotoStmt(int TargetPc) : Stmt;
public sealed record CondGotoStmt(Expr Condition, int TargetPc) : Stmt;

public sealed record DecompiledFunction(
    string Name,
    int ParamCount,
    IReadOnlyList<Stmt> Body,
    int UnstructuredJumpCount,
    int UncoveredReachableBlocks = 0);

public sealed record DecompiledFile(
    YaplFile SourceFile,
    IReadOnlyList<DecompiledFunction> Functions);
