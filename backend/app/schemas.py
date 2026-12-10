
from pydantic import BaseModel, Field


class CodeReviewRequest(BaseModel):
    code: str = Field(min_length=1)
    language: str = Field(min_length=1)


class CodeReviewResponse(BaseModel):
    language: str
    lines_of_code: int
    message: str
    suggestions: list[str]
