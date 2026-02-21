from langchain_openai import ChatOpenAI
from langchain_core.messages import HumanMessage, SystemMessage

import os
os.environ["OPENAI_API_KEY"] = "sk-CLbttvw2MREEisAj6Whc9A"

chat = ChatOpenAI(
    base_url="https://litellm.wenni.io",
    model="gpt-5",
    temperature=0.1
)

messages = [
    SystemMessage(
        content="You are a helpful assistant that im using to make a test request to."
    ),
    HumanMessage(
        content="test from litellm. tell me why it's amazing in 1 sentence"
    ),
]
response = chat.invoke(messages)

print(response)