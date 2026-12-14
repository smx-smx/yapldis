namespace YaplDis.Yapl;

public enum YaplFileType : uint
{
    /// <summary>HTML page or template mixed with YAPL bytecode.</summary>
    Tpl = 0,

    /// <summary>Pure YAPL module containing named functions.</summary>
    Yapl = 1,
}
