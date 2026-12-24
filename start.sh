#!/bin/bash
echo "============================================"
echo "  SIEM Rule Tester Bot - Starting Server"
echo "============================================"
cd "$(dirname "$0")"
python3 app.py
