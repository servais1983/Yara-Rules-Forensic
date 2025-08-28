# Fixing Pylance Import Error

## Problem
You're seeing this error in VS Code:
```
Impossible de résoudre l'importation « requests » à partir de la source
```

## Solution

### 1. Verify Python Environment
The `requests` module is already installed and working correctly. Run this to confirm:
```bash
python -c "import requests; print('requests version:', requests.__version__)"
```

### 2. Configure VS Code Python Interpreter

1. **Open Command Palette**: Press `Ctrl+Shift+P`
2. **Select Python Interpreter**: Type "Python: Select Interpreter"
3. **Choose the correct interpreter**: Select `C:\Users\stser\AppData\Local\Programs\Python\Python312\python.exe`

### 3. Reload VS Code Window

1. **Open Command Palette**: Press `Ctrl+Shift+P`
2. **Reload Window**: Type "Developer: Reload Window"
3. **Press Enter** to reload

### 4. Alternative: Manual Configuration

If the above doesn't work, manually edit your VS Code settings:

1. **Open Settings**: Press `Ctrl+,`
2. **Search for "python.defaultInterpreterPath"**
3. **Set the value to**: `C:\Users\stser\AppData\Local\Programs\Python\Python312\python.exe`

### 5. Verify Fix

After following these steps, the Pylance error should disappear. You can verify by:

1. Opening `cortex_xdr_scripts/cortex_yara_deployment.py`
2. Checking that the `import requests` line no longer shows an error
3. Running the test script: `python test_imports.py`

## Project Configuration Files Created

I've created these configuration files to help VS Code understand your project:

- `.vscode/settings.json` - VS Code workspace settings
- `pyrightconfig.json` - Pylance/Pyright configuration
- `test_imports.py` - Test script to verify imports

## PowerShell Deployment Script

I've also created `deploy.ps1` as a Windows-compatible alternative to the bash script. To run it:

```powershell
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process
.\deploy.ps1
```

## Next Steps

1. ✅ Fix Pylance import error (this guide)
2. 🔄 Configure Cortex XDR API credentials
3. 🚀 Deploy Yara rules to your environment
4. 📊 Monitor for detections

## Support

If you continue to have issues:
1. Check that Python 3.12 is installed correctly
2. Verify pip is working: `pip --version`
3. Reinstall requests if needed: `pip install requests`
4. Restart VS Code completely
