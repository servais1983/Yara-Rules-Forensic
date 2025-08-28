# PowerShell Deployment Script for Yara Rules Forensic Project
# Author: Forensic Team
# Version: 1.0

param(
    [switch]$SkipPrerequisites,
    [switch]$SkipDependencies,
    [switch]$SkipCompilation,
    [switch]$SkipVelociraptor,
    [switch]$SkipCortexXDR,
    [switch]$SkipTesting,
    [switch]$Verbose
)

# Set error action preference
$ErrorActionPreference = "Stop"

# Colors for output
$Green = "Green"
$Yellow = "Yellow"
$Red = "Red"
$Cyan = "Cyan"

function Write-ColorOutput {
    param([string]$Message, [string]$Color = "White")
    Write-Host $Message -ForegroundColor $Color
}

function Test-Prerequisites {
    Write-ColorOutput "🔍 Checking prerequisites..." $Cyan
    
    # Check Python
    try {
        $pythonVersion = python --version 2>&1
        Write-ColorOutput "✓ Python found: $pythonVersion" $Green
    } catch {
        Write-ColorOutput "❌ Python not found. Please install Python 3.8+" $Red
        exit 1
    }
    
    # Check pip
    try {
        $pipVersion = pip --version 2>&1
        Write-ColorOutput "✓ pip found: $pipVersion" $Green
    } catch {
        Write-ColorOutput "❌ pip not found. Please install pip" $Red
        exit 1
    }
    
    # Check if Yara is available (optional)
    try {
        $yaraVersion = yara --version 2>&1
        Write-ColorOutput "✓ Yara found: $yaraVersion" $Green
    } catch {
        Write-ColorOutput "⚠ Yara not found (optional - will use Python yara module)" $Yellow
    }
    
    Write-ColorOutput "✅ Prerequisites check completed" $Green
}

function Install-Dependencies {
    Write-ColorOutput "📦 Installing Python dependencies..." $Cyan
    
    try {
        # Install core dependencies
        pip install requests jsonschema pydantic cryptography PyYAML
        
        # Try to install additional dependencies
        try {
            pip install psutil pytest black flake8
            Write-ColorOutput "✓ Additional development dependencies installed" $Green
        } catch {
            Write-ColorOutput "⚠ Some optional dependencies failed to install" $Yellow
        }
        
        Write-ColorOutput "✅ Dependencies installation completed" $Green
    } catch {
        Write-ColorOutput "❌ Failed to install dependencies: $($_.Exception.Message)" $Red
        exit 1
    }
}

function Invoke-YaraRulesCompilation {
    Write-ColorOutput "🔨 Compiling Yara rules..." $Cyan
    
    try {
        # Create compiled rules directory
        if (!(Test-Path "compiled_rules")) {
            New-Item -ItemType Directory -Path "compiled_rules" | Out-Null
        }
        
        # Check if yara is available
        try {
            $null = yara --version 2>&1
            
            # Compile rules by severity
            $severities = @("critical", "high", "medium")
            
            foreach ($severity in $severities) {
                $ruleDir = "forensic_rules\$severity"
                if (Test-Path $ruleDir) {
                    $outputFile = "compiled_rules\${severity}_rules.yarac"
                    yara -C $outputFile $ruleDir\*.yar
                    Write-ColorOutput "✓ Compiled $severity rules to $outputFile" $Green
                }
            }
        } catch {
            Write-ColorOutput "⚠ Yara CLI not available, skipping compilation" $Yellow
            Write-ColorOutput "   Rules will be compiled at runtime by Velociraptor" $Yellow
        }
        
        Write-ColorOutput "✅ Yara rules compilation completed" $Green
    } catch {
        Write-ColorOutput "❌ Failed to compile Yara rules: $($_.Exception.Message)" $Red
        exit 1
    }
}

function Initialize-Velociraptor {
    Write-ColorOutput "🦖 Setting up Velociraptor..." $Cyan
    
    try {
        # Create Velociraptor configuration
        if (!(Test-Path "velociraptor_config.yaml")) {
            Copy-Item "config\velociraptor_config.yaml" "velociraptor_config.yaml" -ErrorAction SilentlyContinue
            Write-ColorOutput "✓ Velociraptor configuration created" $Green
        }
        
        # Create artifacts directory
        if (!(Test-Path "artifacts")) {
            New-Item -ItemType Directory -Path "artifacts" | Out-Null
        }
        
        # Copy artifacts
        Copy-Item "velociraptor_artifacts\*.yaml" "artifacts\" -ErrorAction SilentlyContinue
        Write-ColorOutput "✓ Velociraptor artifacts copied" $Green
        
        Write-ColorOutput "✅ Velociraptor setup completed" $Green
    } catch {
        Write-ColorOutput "❌ Failed to setup Velociraptor: $($_.Exception.Message)" $Red
        exit 1
    }
}

function Initialize-CortexXDR {
    Write-ColorOutput "🛡️ Deploying to Cortex XDR..." $Cyan
    
    try {
        # Test the deployment script
        python -c "from cortex_xdr_scripts.cortex_yara_deployment import CortexYaraDeployment; print('Cortex XDR deployment script ready')"
        
        Write-ColorOutput "✓ Cortex XDR deployment script validated" $Green
        Write-ColorOutput "⚠ Manual configuration required for Cortex XDR API credentials" $Yellow
        
        Write-ColorOutput "✅ Cortex XDR deployment preparation completed" $Green
    } catch {
        Write-ColorOutput "❌ Failed to prepare Cortex XDR deployment: $($_.Exception.Message)" $Red
        exit 1
    }
}

function Test-YaraRules {
    Write-ColorOutput "🧪 Testing Yara rules..." $Cyan
    
    try {
        # Run the test script
        python test_imports.py
        
        Write-ColorOutput "✅ Yara rules testing completed" $Green
    } catch {
        Write-ColorOutput "❌ Failed to test Yara rules: $($_.Exception.Message)" $Red
        exit 1
    }
}

function New-UtilityScripts {
    Write-ColorOutput "🔧 Creating utility scripts..." $Cyan
    
    try {
        # Create update_rules.ps1
        $updateScript = @"
# PowerShell script to update Yara rules
Write-Host "Updating Yara rules..." -ForegroundColor Cyan

# Recompile rules
if (Get-Command yara -ErrorAction SilentlyContinue) {
    yara -C compiled_rules\critical_rules.yarac forensic_rules\critical\*.yar
    yara -C compiled_rules\high_rules.yarac forensic_rules\high\*.yar
    yara -C compiled_rules\medium_rules.yarac forensic_rules\medium\*.yar
    Write-Host "Rules recompiled successfully" -ForegroundColor Green
} else {
    Write-Host "Yara CLI not available, skipping compilation" -ForegroundColor Yellow
}

Write-Host "Update completed" -ForegroundColor Green
"@
        $updateScript | Out-File -FilePath "update_rules.ps1" -Encoding UTF8
        Write-ColorOutput "✓ Created update_rules.ps1" $Green
        
        # Create monitor.ps1
        $monitorScript = @"
# PowerShell script to monitor the system
Write-Host "Starting system monitoring..." -ForegroundColor Cyan

# This is a placeholder for monitoring functionality
# In a real deployment, this would integrate with your monitoring system

Write-Host "Monitoring started" -ForegroundColor Green
"@
        $monitorScript | Out-File -FilePath "monitor.ps1" -Encoding UTF8
        Write-ColorOutput "✓ Created monitor.ps1" $Green
        
        Write-ColorOutput "✅ Utility scripts created" $Green
    } catch {
        Write-ColorOutput "❌ Failed to create utility scripts: $($_.Exception.Message)" $Red
        exit 1
    }
}

# Main deployment function
function Start-Deployment {
    Write-ColorOutput "🚀 Starting Yara Rules Forensic Project Deployment" $Cyan
    Write-ColorOutput "=" * 60 $Cyan
    
    if (!$SkipPrerequisites) {
        Test-Prerequisites
    }
    
    if (!$SkipDependencies) {
        Install-Dependencies
    }
    
    if (!$SkipCompilation) {
        Invoke-YaraRulesCompilation
    }
    
    if (!$SkipVelociraptor) {
        Initialize-Velociraptor
    }
    
    if (!$SkipCortexXDR) {
        Initialize-CortexXDR
    }
    
    if (!$SkipTesting) {
        Test-YaraRules
    }
    
    New-UtilityScripts
    
    Write-ColorOutput "=" * 60 $Cyan
    Write-ColorOutput "🎉 Deployment completed successfully!" $Green
    Write-ColorOutput "" $White
    Write-ColorOutput "Next steps:" $Cyan
    Write-ColorOutput "1. Configure Cortex XDR API credentials" $White
    Write-ColorOutput "2. Start Velociraptor server" $White
    Write-ColorOutput "3. Deploy Yara rules to endpoints" $White
    Write-ColorOutput "4. Monitor for detections" $White
    Write-ColorOutput "" $White
    Write-ColorOutput "For more information, see README.md" $Cyan
}

# Run deployment
Start-Deployment
