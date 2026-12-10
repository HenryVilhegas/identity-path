@echo off
title Identity Path - servidor (feche esta janela para parar)
cd /d "%~dp0app"
start "" http://localhost:8020
python -m http.server 8020
pause
