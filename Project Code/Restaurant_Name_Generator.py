from langchain_openai import ChatOpenAI
from langchain_core.messages import HumanMessage
from langchain_core.prompts import PromptTemplate 
import os

api_key = "sk-JGijJxXqPUtPMReTbj-L6A"
base_url = "https://litellm.wenni.io"


llm = ChatOpenAI(
    openai_api_key=api_key, 
    base_url=base_url,
    model="aws-claude-opus-4-5",   # gpt-5, aws-claude-opus-4-5
    temperature=0.8
)


prompt_template = PromptTemplate(
    input_variables=['cuisine'],
    template="I want to open a restaurant for {cuisine} food. Suggest a unique and catchy name for my restaurant. Only 1 Name"
)



chain = prompt_template | llm

response = chain.invoke({"cuisine": "Indian"})

print(response.content)