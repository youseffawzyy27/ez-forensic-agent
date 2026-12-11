@echo off
cd /d "%~dp0"
echo Checking if the Groq model is available...
python -c "from dotenv import load_dotenv;load_dotenv();import os;from openai import OpenAI;c=OpenAI(api_key=os.getenv('GROQ_API_KEY'),base_url='https://api.groq.com/openai/v1');print(c.chat.completions.create(model=os.getenv('MODEL'),messages=[{'role':'user','content':'Say: READY'}]).choices[0].message.content)"
pause
