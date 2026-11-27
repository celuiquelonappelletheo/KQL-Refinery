using System.Text.Json;
using Kusto.Language;
using Kusto.Language.Syntax;

// API publique de microsoft/Kusto-Query-Language : KustoCode.Parse, nœuds typés, GetDescendants.
var json = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

while (Console.ReadLine() is { } line)
{
    if (string.IsNullOrWhiteSpace(line))
    {
        continue;
    }

    string query;
    try
    {
        query = JsonSerializer.Deserialize<QueryRequest>(line, json)?.Q ?? "";
    }
    catch (JsonException ex)
    {
        Console.WriteLine(JsonSerializer.Serialize(Ir.Fail(ex.Message), json));
        continue;
    }

    Console.WriteLine(JsonSerializer.Serialize(Parse(query), json));
}

static Ir Parse(string query)
{
    if (string.IsNullOrWhiteSpace(query))
    {
        return Ir.Fail("requête vide");
    }

    var code = KustoCode.Parse(query);
    var error = code.GetDiagnostics().FirstOrDefault(d => d.Severity == DiagnosticSeverity.Error);
    if (error == null)
    {
        return Extract(code);
    }

    var chunks = Chunks(query, code);
    if (chunks.Count <= 1)
    {
        return Ir.Fail(error.Message);
    }

    var merged = new List<Pred>();
    var refs = new List<string>();
    var failures = new List<string>();
    var mainOther = false;
    var first = true;
    foreach (var chunk in chunks)
    {
        var sub = KustoCode.Parse(chunk);
        var subError = sub.GetDiagnostics().FirstOrDefault(d => d.Severity == DiagnosticSeverity.Error);
        if (subError != null)
        {
            failures.Add(subError.Message);
            continue;
        }

        var part = Extract(sub);
        if (!part.Parsed)
        {
            failures.Add(part.Error ?? "illisible");
            continue;
        }

        if (first)
        {
            mainOther = part.OtherLogicBefore;
            first = false;
        }

        merged.AddRange(part.Predicates);
        foreach (var name in part.WatchlistRefs)
        {
            if (!refs.Contains(name))
            {
                refs.Add(name);
            }
        }
    }

    if (first)
    {
        return Ir.Fail(failures.FirstOrDefault() ?? error.Message);
    }

    return new Ir(true, null, mainOther, refs, merged, failures);
}

static List<string> Chunks(string query, KustoCode code)
{
    var statements = code.Syntax.GetDescendants<ExpressionStatement>().OrderBy(s => s.TextStart).ToList();
    if (statements.Count <= 1)
    {
        return new();
    }

    var chunks = new List<string>();
    var start = 0;
    foreach (var statement in statements)
    {
        var end = Math.Clamp(statement.End, start, query.Length);
        var chunk = query.Substring(start, end - start).Trim();
        if (chunk.Length > 0)
        {
            chunks.Add(chunk);
        }

        start = end;
    }

    return chunks;
}

static Ir Extract(KustoCode code)
{

    var lets = new Dictionary<string, Expression>(StringComparer.OrdinalIgnoreCase);
    foreach (var let in code.Syntax.GetDescendants<LetStatement>())
    {
        if (!string.IsNullOrWhiteSpace(let.Name.SimpleName) && let.Expression != null)
        {
            lets[let.Name.SimpleName] = let.Expression;
        }
    }

    var expressions = code.Syntax.GetDescendants<ExpressionStatement>()
        .Where(statement => !InFunction(statement) && statement.Expression != null)
        .Select(statement => statement.Expression!)
        .ToList();
    if (expressions.Count == 0)
    {
        return Ir.Fail("pas de requête après les let");
    }

    var predicates = new List<Pred>();
    var mainOther = false;
    var first = true;
    foreach (var expression in expressions)
    {
        var local = false;
        WalkRoot(expression, lets, predicates, ref local);
        if (first)
        {
            mainOther = local;
            first = false;
        }
    }

    foreach (var function in code.Syntax.GetDescendants<FunctionDeclaration>())
    {
        if (function.Body?.Expression == null)
        {
            continue;
        }

        var ignored = false;
        WalkRoot(function.Body.Expression, lets, predicates, ref ignored);
    }

    foreach (var let in code.Syntax.GetDescendants<LetStatement>())
    {
        if (let.Expression == null || let.Expression is FunctionDeclaration)
        {
            continue;
        }

        var ignored = false;
        WalkRoot(let.Expression, lets, predicates, ref ignored);
    }

    var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    var analyzed = KustoCode.ParseAndAnalyze(code.Syntax.ToString(), GlobalState.Default);
    foreach (var call in analyzed.Syntax.GetDescendants<FunctionCallExpression>())
    {
        var name = call.Name.SimpleName;
        if (string.IsNullOrWhiteSpace(name) || !known.Add(name) || lets.ContainsKey(name))
        {
            continue;
        }

        if (call.ReferencedSymbol != null
            || name.Equals("_GetWatchlist", StringComparison.OrdinalIgnoreCase)
            || name.Equals("FileProfile", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("_Im_", StringComparison.OrdinalIgnoreCase))
        {
            continue;
        }

        predicates.Add(new Pred("missing_fn", null, new List<string> { name }, new(), "avant", Snip(call), false));
    }

    return new Ir(true, null, mainOther, Watchlists(code.Syntax), predicates, new());
}

static bool InFunction(SyntaxNode node)
{
    for (var parent = node.Parent; parent != null; parent = parent.Parent)
    {
        if (parent is FunctionBody)
        {
            return true;
        }
    }

    return false;
}

static void WalkRoot(Expression root, Dictionary<string, Expression> lets, List<Pred> predicates, ref bool other)
{
    var local = false;
    var start = predicates.Count;
    foreach (var filter in root.GetDescendants<FilterOperator>())
    {
        if (filter.Condition == null)
        {
            continue;
        }

        var after = AfterSummarize(filter);
        predicates.AddRange(Predicates(filter.Condition, after ? "apres" : "avant", lets));
        if (!after && HasOtherLogic(filter.Condition))
        {
            local = true;
        }
    }

    foreach (var join in root.GetDescendants<JoinOperator>())
    {
        if (!IsLeftAnti(join))
        {
            continue;
        }

        var value = Collect(join.Expression, lets, 0);
        if (value.Literals.Count == 0 && value.Watchlists.Count == 0)
        {
            continue;
        }

        predicates.Add(new Pred(
            "not_in",
            null,
            value.Literals,
            value.Watchlists,
            AfterSummarize(join) ? "apres" : "avant",
            Snip(join),
            false));
    }

    foreach (var table in root.GetDescendantsOrSelf<DataTableExpression>())
    {
        var value = Collect(table, lets, 0);
        if (value.Literals.Count == 0 && value.Watchlists.Count == 0)
        {
            continue;
        }

        predicates.Add(new Pred("in", null, value.Literals, value.Watchlists, "avant", Snip(table), false));
    }

    foreach (var external in root.GetDescendantsOrSelf<ExternalDataExpression>())
    {
        var uris = external.GetDescendants<LiteralExpression>()
            .Where(lit => lit.Kind == SyntaxKind.StringLiteralExpression)
            .Select(lit => lit.LiteralValue?.ToString())
            .Where(text => text != null && (text.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || text.StartsWith("http://", StringComparison.OrdinalIgnoreCase)))
            .Select(text => text!)
            .Distinct()
            .ToList();
        if (uris.Count == 0)
        {
            continue;
        }

        predicates.Add(new Pred("external", null, uris, new(), "avant", Snip(external), false));
    }

    foreach (var join in root.GetDescendants<JoinOperator>())
    {
        var table = SourceName(join.Expression);
        if (table == null || table.IndexOf("ThreatIntel", StringComparison.OrdinalIgnoreCase) < 0)
        {
            continue;
        }

        predicates.Add(new Pred(
            "external",
            null,
            new List<string> { table },
            new(),
            AfterSummarize(join) ? "apres" : "avant",
            Snip(join),
            false));
    }

    for (var i = start; i < predicates.Count; i++)
    {
        predicates[i] = predicates[i] with { OtherBefore = local };
    }

    other = local;
}

static string? SourceName(Expression? expression)
{
    while (expression is ParenthesizedExpression paren)
    {
        expression = paren.Expression;
    }

    while (expression is PipeExpression pipe)
    {
        expression = pipe.Expression;
    }

    return expression is NameReference name ? name.SimpleName : null;
}

static bool AfterSummarize(SyntaxNode node)
{
    for (var parent = node.Parent; parent != null; parent = parent.Parent)
    {
        if (parent is PipeExpression pipe && ReferenceEquals(pipe.Operator, node))
        {
            return ChainHasSummarize(pipe.Expression);
        }

        node = parent;
    }

    return false;
}

static bool ChainHasSummarize(Expression? expression)
{
    while (expression is PipeExpression pipe)
    {
        if (pipe.Operator?.Kind == SyntaxKind.SummarizeOperator)
        {
            return true;
        }

        expression = pipe.Expression;
    }

    return false;
}

static List<Pred> Predicates(Expression condition, string phase, Dictionary<string, Expression> lets)
{
    var found = new List<Pred>();
    Walk(condition, false);
    return found;

    void Walk(Expression node, bool inverted)
    {
        if (node is ParenthesizedExpression paren && paren.Expression != null)
        {
            Walk(paren.Expression, inverted);
            return;
        }

        if (node is FunctionCallExpression call && call.Name.SimpleName.Equals("not", StringComparison.OrdinalIgnoreCase))
        {
            var argument = call.ArgumentList?.GetDescendants<Expression>().FirstOrDefault();
            if (argument != null)
            {
                Walk(argument, !inverted);
            }

            return;
        }

        if (node is BinaryExpression binary && node.Kind is SyntaxKind.AndExpression or SyntaxKind.OrExpression)
        {
            Walk(binary.Left, inverted);
            Walk(binary.Right, inverted);
            return;
        }

        if (!IsList(node.Kind))
        {
            return;
        }

        var left = ListLeft(node);
        var right = ListRight(node);
        if (left == null || right == null)
        {
            return;
        }

        var value = Collect(right, lets, 0);
        if (value.Literals.Count == 0 && value.Watchlists.Count == 0)
        {
            return;
        }

        var negative = IsNegative(node.Kind) ^ inverted;
        found.Add(new Pred(negative ? "not_in" : "in", Column(left), value.Literals, value.Watchlists, phase, Snip(node), false));
    }
}

static bool HasOtherLogic(Expression condition)
{
    return Other(condition);

    static bool Other(Expression node)
    {
        if (node is ParenthesizedExpression paren && paren.Expression != null)
        {
            return Other(paren.Expression);
        }

        if (node is FunctionCallExpression call && call.Name.SimpleName.Equals("not", StringComparison.OrdinalIgnoreCase))
        {
            var argument = call.ArgumentList?.GetDescendants<Expression>().FirstOrDefault();
            return argument != null && !IsList(argument.Kind) && Other(argument);
        }

        if (node is BinaryExpression binary && node.Kind is SyntaxKind.AndExpression or SyntaxKind.OrExpression)
        {
            return Other(binary.Left) || Other(binary.Right);
        }

        if (IsNegative(node.Kind) || IsTime(node))
        {
            return false;
        }

        return IsPositive(node.Kind)
            || node.Kind is SyntaxKind.GreaterThanExpression
                or SyntaxKind.GreaterThanOrEqualExpression
                or SyntaxKind.LessThanExpression
                or SyntaxKind.LessThanOrEqualExpression
                or SyntaxKind.HasExpression
                or SyntaxKind.ContainsExpression
                or SyntaxKind.StartsWithExpression
                or SyntaxKind.EndsWithExpression
                or SyntaxKind.MatchesRegexExpression
                or SyntaxKind.BetweenExpression
            || node is FunctionCallExpression;
    }
}

static bool IsNegative(SyntaxKind kind) => kind is SyntaxKind.NotInExpression
    or SyntaxKind.NotInCsExpression
    or SyntaxKind.NotEqualExpression
    or SyntaxKind.BangTildeExpression
    or SyntaxKind.NotHasExpression
    or SyntaxKind.NotHasCsExpression
    or SyntaxKind.NotContainsExpression
    or SyntaxKind.NotContainsCsExpression
    or SyntaxKind.NotStartsWithExpression
    or SyntaxKind.NotStartsWithCsExpression;

static bool IsPositive(SyntaxKind kind) => kind is SyntaxKind.InExpression
    or SyntaxKind.InCsExpression
    or SyntaxKind.HasAnyExpression
    or SyntaxKind.EqualExpression
    or SyntaxKind.EqualTildeExpression;

static bool IsList(SyntaxKind kind) => IsNegative(kind) || IsPositive(kind);

static bool IsTime(Expression node)
{
    if (node is not BinaryExpression binary)
    {
        return false;
    }

    var column = Column(binary.Left);
    var time = column != null && (
        column.Equals("TimeGenerated", StringComparison.OrdinalIgnoreCase)
        || column.Equals("TimeReceived", StringComparison.OrdinalIgnoreCase)
        || column.Equals("Timestamp", StringComparison.OrdinalIgnoreCase)
        || column.Equals("EventTime", StringComparison.OrdinalIgnoreCase));
    return time && binary.Right.GetDescendantsOrSelf<FunctionCallExpression>()
        .Any(call => call.Name.SimpleName.Equals("ago", StringComparison.OrdinalIgnoreCase));
}

static Value Collect(SyntaxNode? node, Dictionary<string, Expression> lets, int depth)
{
    return CollectBound(node, lets, depth, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
}

static Value CollectBound(SyntaxNode? node, Dictionary<string, Expression> lets, int depth, HashSet<string> seen)
{
    var value = new Value();
    if (node == null || depth > 8)
    {
        return value;
    }

    if (node is PipeExpression || node.GetDescendants<PipeExpression>().Any())
    {
        value.Watchlists.AddRange(Watchlists(node));
        return value;
    }

    foreach (var literal in node.GetDescendantsOrSelf<LiteralExpression>())
    {
        if (InsideWatchlist(literal))
        {
            continue;
        }

        if (literal.Kind is SyntaxKind.StringLiteralExpression or SyntaxKind.LongLiteralExpression or SyntaxKind.IntLiteralExpression
            && literal.LiteralValue?.ToString() is { Length: > 0 } text)
        {
            value.Literals.Add(text);
        }
    }

    foreach (var name in node.GetDescendantsOrSelf<NameReference>())
    {
        if (name.Parent is FunctionCallExpression || !seen.Add(name.SimpleName))
        {
            continue;
        }

        Expression? bound = null;
        if (!lets.TryGetValue(name.SimpleName, out bound))
        {
            bound = VisibleExtend(name);
        }

        if (bound != null && !IsExternalFeed(bound))
        {
            var inner = CollectBound(bound, lets, depth + 1, seen);
            value.Literals.AddRange(inner.Literals);
            value.Watchlists.AddRange(inner.Watchlists);
        }
    }

    foreach (var watchlist in Watchlists(node))
    {
        if (!value.Watchlists.Contains(watchlist))
        {
            value.Watchlists.Add(watchlist);
        }
    }

    return value;
}

static bool IsExternalFeed(SyntaxNode node) =>
    node is ExternalDataExpression || node.GetDescendantsOrSelf<ExternalDataExpression>().Any();

static Expression? VisibleExtend(NameReference name)
{
    for (var parent = name.Parent; parent != null; parent = parent.Parent)
    {
        if (parent is not PipeExpression pipe || pipe.Expression == null || pipe.Expression.IsAncestorOf(name))
        {
            continue;
        }

        var bound = ExtendValue(pipe.Expression, name.SimpleName);
        if (bound != null)
        {
            return bound;
        }
    }

    return null;
}

static Expression? ExtendValue(Expression? expression, string name)
{
    while (expression is PipeExpression pipe)
    {
        if (pipe.Operator is ExtendOperator extend)
        {
            foreach (var named in extend.GetDescendants<SimpleNamedExpression>())
            {
                if (named.Name.SimpleName.Equals(name, StringComparison.OrdinalIgnoreCase) && named.Expression != null)
                {
                    return named.Expression;
                }
            }
        }

        expression = pipe.Expression;
    }

    return null;
}

static List<string> Watchlists(SyntaxNode root)
{
    var names = new List<string>();
    foreach (var call in root.GetDescendantsOrSelf<FunctionCallExpression>())
    {
        if (!call.Name.SimpleName.Equals("_GetWatchlist", StringComparison.OrdinalIgnoreCase))
        {
            continue;
        }

        var name = call.ArgumentList?.GetDescendants<LiteralExpression>()
            .FirstOrDefault(lit => lit.Kind == SyntaxKind.StringLiteralExpression)
            ?.LiteralValue?.ToString();
        if (!string.IsNullOrEmpty(name) && !names.Contains(name))
        {
            names.Add(name);
        }
    }

    return names;
}

static bool InsideWatchlist(SyntaxNode node)
{
    for (var parent = node.Parent; parent != null; parent = parent.Parent)
    {
        if (parent is FunctionCallExpression call
            && call.Name.SimpleName.Equals("_GetWatchlist", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
    }

    return false;
}

static bool IsLeftAnti(JoinOperator join)
{
    foreach (var literal in join.GetDescendants<LiteralExpression>())
    {
        if (join.Expression != null && join.Expression.IsAncestorOf(literal))
        {
            continue;
        }

        if (literal.LiteralValue?.ToString()?.Equals("leftanti", StringComparison.OrdinalIgnoreCase) == true)
        {
            return true;
        }
    }

    return false;
}

static Expression? ListLeft(Expression node) => node switch
{
    InExpression list => list.Left,
    HasAnyExpression list => list.Left,
    BinaryExpression binary => binary.Left,
    _ => null,
};

static SyntaxNode? ListRight(Expression node) => node switch
{
    InExpression list => list.Right,
    HasAnyExpression list => list.Right,
    BinaryExpression binary => binary.Right,
    _ => null,
};

static string? Column(Expression node) => node switch
{
    NameReference name => name.SimpleName,
    PathExpression path => path.GetDescendants<NameReference>().LastOrDefault()?.SimpleName,
    _ => null,
};

static string Snip(SyntaxNode node)
{
    var text = string.Join(" ", node.ToString().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
    return text.Length <= 240 ? text : text[..240];
}

sealed record QueryRequest(string Q);

sealed record Pred(string Op, string? Column, List<string> Literals, List<string> Watchlists, string Phase, string Snippet, bool OtherBefore);

sealed record Ir(bool Parsed, string? Error, bool OtherLogicBefore, List<string> WatchlistRefs, List<Pred> Predicates, List<string> FragmentErrors)
{
    public static Ir Fail(string error) => new(false, error, false, new(), new(), new());
}

sealed class Value
{
    public List<string> Literals { get; } = new();
    public List<string> Watchlists { get; } = new();
}
