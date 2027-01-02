$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PWD 'fixture.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) {
    $report = @{ status = 'PARSER_REJECTED'; diagnostics = @($errors | ForEach-Object {
        @{ start = $_.Extent.StartOffset; end = $_.Extent.EndOffset; errorId = $_.ErrorId; message = $_.Message }
    }) }
    $report | ConvertTo-Json -Depth 8 -Compress
    exit 0
}
$assembly = [System.Management.Automation.Language.Parser].Assembly
$perm = $assembly.GetType('System.Management.Automation.TypeInferenceRuntimePermissions')
$inference = $assembly.GetType('System.Management.Automation.AstTypeInference')
$infer = $inference.GetMethod('InferTypeOf', [type[]]@([System.Management.Automation.Language.Ast], $perm))
$none = [Enum]::Parse($perm, 'None')
if ([int]$none -ne 0) { throw 'Runtime evaluation permission was not disabled' }
$analysis = $assembly.GetType('System.Management.Automation.Language.VariableAnalysis')
$analyze = @($analysis.GetMethods([System.Reflection.BindingFlags]'Public,NonPublic,Static') | Where-Object Name -eq Analyze)
if ($analyze.Count -ne 1) { throw 'Unrecognized analysis API' }
$slot = [System.Management.Automation.Language.VariableExpressionAst].GetProperty('TupleIndex', [System.Reflection.BindingFlags]'Public,NonPublic,Instance')
function Infer-ClosedType($node) {
    @($infer.Invoke($null, [object[]]@($node.PSObject.BaseObject, $none)) | ForEach-Object Name)
}
$result = [System.Collections.Generic.List[object]]::new()
$funcs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
foreach ($f in $funcs) {
    $res = $analyze[0].Invoke($null, [object[]]@($f.Body.PSObject.BaseObject, $false, $false))
    $slots = $res.Item2
    $result.Add(@{ kind='FUNCTION'; owner=$f.Name; name=$f.Name; start=$f.Extent.StartOffset; end=$f.Extent.EndOffset })
    $vars = @($f.Body.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true))
    foreach ($v in $vars) {
        if ($v.Splatted -or -not $v.VariablePath.IsUnqualified) { throw 'Outside variable form' }
        $name = $v.VariablePath.UserPath
        $nativeSlot = [int]$slot.GetValue($v.PSObject.BaseObject)
        $mapped = if ($slots.ContainsKey($name)) { [int]$slots[$name] } else { -2 }
        $kind='REFERENCE'; $declared=$null
        if ($v.Parent -is [System.Management.Automation.Language.ParameterAst]) {
            $kind='PARAMETER'; $declared=$v.Parent.StaticType.FullName
        } elseif ($v.Parent -is [System.Management.Automation.Language.ConvertExpressionAst] -and $v.Parent.Parent -is [System.Management.Automation.Language.AssignmentStatementAst] -and $v.Parent.Parent.Left -eq $v.Parent) {
            $kind='LOCAL'; $declared=$v.Parent.StaticType.FullName
        }
        $inferred=if($kind -eq 'REFERENCE') {@(Infer-ClosedType $v)} else {@()}
        $result.Add(@{kind=$kind;owner=$f.Name;name=$name;start=$v.Extent.StartOffset;end=$v.Extent.EndOffset;slot=$nativeSlot;mapSlot=$mapped;declaredType=$declared;inferred=@($inferred)})
    }
    $commands=@($f.Body.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst]},$true))
    foreach($c in $commands) {
        $n=$c.CommandElements[0]
        $result.Add(@{kind='CALL';owner=$f.Name;name=$c.GetCommandName();start=$n.Extent.StartOffset;end=$n.Extent.EndOffset;arity=$c.CommandElements.Count-1})
    }
    $binaries=@($f.Body.FindAll({param($n) $n -is [System.Management.Automation.Language.BinaryExpressionAst]},$true))
    foreach($b in $binaries) {
        $result.Add(@{kind='BINARY';owner=$f.Name;name=$b.Operator.ToString();start=$b.Extent.StartOffset;end=$b.Extent.EndOffset;inferred=@(Infer-ClosedType $b)})
    }
}
@{status='OBSERVED';records=@($result.ToArray());runtimePermission='None'} | ConvertTo-Json -Depth 8 -Compress
