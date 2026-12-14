#!/bin/bash

git clone git@github.com:unreasonablecoder/AEGIS-SOC.git
cd AEGIS-SOC
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
streamlit run app/app.py
