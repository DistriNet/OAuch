# Check a compiled case and its document dependencies without executing Run().
param(
    [Parameter(Mandatory)] [string] $TestId,
    [Parameter(Mandatory)] [string] $DocumentId
)
$ErrorActionPreference = 'Stop'
if ([Environment]::Version.Major -lt 11) {
    throw 'Use PowerShell running on .NET 11 or later.'
}
$assembly = 'src/OAuch/OAuch/bin/Debug/net11.0/OAuch.Compliance.dll'
if (!(Test-Path -LiteralPath $assembly)) {
    throw 'Run dotnet build src/OAuch/OAuch.sln from the repository root first.'
}
[void][System.Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $assembly).Path)
$database = [OAuch.Compliance.ComplianceDatabase]
$target = $database::Tests[$TestId]
if (!$target) { throw "Undiscovered test $TestId" }
$owners = @($database::AllTests | Where-Object ResultType -EQ $target.ResultType)
if ($owners.Count -ne 1) { throw "Shared result type for $($owners.TestId -join ', ')" }
$document = $database::Documents[$DocumentId]
if (!$document) { throw "Unknown document $DocumentId" }

# Walk the same roots as TestRunManager.CreateEmptyResults. Check cycles before descending.
$visited = @{}
function Test-OAuchDependency {
    param($Case)
    $id = $Case.TestId
    if ($visited[$id] -eq 'visiting') { throw "Cyclic dependency at $id" }
    if ($visited[$id] -eq 'done') { return }
    $visited[$id] = 'visiting'
    $result = $Case.CreateEmptyResult()
    if ($result.GetType() -ne $Case.ResultType -or $result.TestId -cne $id) {
        throw "Unexpected result for $id"
    }
    $implementation = $result.ImplementationType
    if ($implementation.IsAbstract -or !$implementation.IsSubclassOf([OAuch.Compliance.Tests.TestImplementation])) {
        throw "Invalid implementation for $id"
    }
    $constructors = $implementation.GetConstructors()
    if ($constructors.Length -ne 1) { throw "Expected one public constructor for $implementation" }
    $types = $constructors[0].GetParameters().ParameterType
    if ($types -notcontains [OAuch.Shared.TestRunContext] -or $types -notcontains $Case.ResultType) {
        throw "Missing context or exact result parameter on $implementation"
    }
    foreach ($type in $types) {
        if ($type -eq [OAuch.Shared.TestRunContext] -or $type -eq $Case.ResultType) { continue }
        $dependency = $database::FindTestByResultType($type)
        if (!$dependency) { throw "Unresolved parameter $type on $implementation" }
        Test-OAuchDependency $dependency
    }
    $visited[$id] = 'done'
}

Test-OAuchDependency $database::Tests[$document.IsSupportedTest]
foreach ($entry in ($document.Countermeasures + $document.DeprecatedFeatures)) {
    Test-OAuchDependency $entry.Test
}
foreach ($case in $document.AdditionalTests) { Test-OAuchDependency $case }
if (!$visited[$TestId]) { throw "$TestId is unreachable from $DocumentId" }
"$TestId is reachable from $DocumentId. Checked $($visited.Count) cases including dependencies."
