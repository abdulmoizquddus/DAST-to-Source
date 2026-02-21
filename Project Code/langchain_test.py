from langchain_openai import OpenAI
import os
os.environ["OPENAI_API_KEY"] = "sk-CLbttvw2MREEisAj6Whc9A"
llm = OpenAI(temperature=0.6)

name = llm.invoke("What is a good name for a company that makes colorful socks?")
print(name)