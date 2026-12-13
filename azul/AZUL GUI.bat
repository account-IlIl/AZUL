@echo off
title AZUL - abuse.ch malware scanner
cd /d "%~dp0"
azul gui
if errorlevel 1 python -m azul gui
if errorlevel 1 pause
