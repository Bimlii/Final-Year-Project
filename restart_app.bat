@echo off
echo 🔄 Restarting CyberSafeCheck Application...
echo.

echo 🛑 Stopping existing Flask processes...
taskkill /f /im python.exe >nul 2>&1
timeout /t 2 /nobreak >nul

echo 🧹 Cleaning up cache files...
if exist "__pycache__" rmdir /s /q "__pycache__"
if exist "*.pyc" del /q "*.pyc"

echo 🔍 Verifying routes are registered...
python -c "from app import app; routes = [rule for rule in app.url_map.iter_rules() if 'resolve_anomaly' in rule.endpoint]; print('✅ resolve_anomaly route found:' if routes else '❌ resolve_anomaly route missing'); [print(f'  {rule.endpoint}: {rule.rule}') for rule in routes]"

echo.
echo 🚀 Starting Flask application...
echo 📱 Access the app at: http://localhost:5000
echo 🔐 Admin login: admin / SecureAdmin2024!
echo.
echo Press Ctrl+C to stop the application
echo.

python app.py 