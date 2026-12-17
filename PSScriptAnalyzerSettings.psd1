# Static analysis settings for PSScriptAnalyzer (used by the build).
# Every rule runs at every severity, except these, which don't fit this project:
@{
    Severity     = @('Error', 'Warning', 'Information')
    ExcludeRules = @(
        # Console output is meant for a person watching the console (colored status lines);
        # nothing in these scripts returns data through Write-Host.
        'PSAvoidUsingWriteHost',
        # Internal helpers (window builders, background-copy cleanup, progress updates) are
        # not public cmdlets; -WhatIf/-Confirm would add no safety. Destructive steps confirm
        # with the user in the UI and only touch the app's own folder.
        'PSUseShouldProcessForStateChangingFunctions',
        # Windows Forms event handlers must accept (sender, eventArgs) even when one is unused.
        'PSReviewUnusedParameter'
    )
}
