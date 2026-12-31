import re
from hashlib import sha256


def chunk_text(
        text: str,
        max_chars: int = 1200,
        overlap: int=150,
) -> list[str]:
    if not text or not text.strip():
        return []

    if max_chars <=0 or overlap <0 or overlap>=max_chars:
        raise ValueError("Invalid chunking configuration")

    text = re.sub(r"\s+", " ", text).strip()

    sentences = re.split(r"(?<=[.!?])\s+",text)

    chunks = []
    current = ""

    for sentence in sentences:
        sentence = sentence.strip()

        if not sentence:
            continue

        if len(sentence)> max_chars:
            if current: 
                chunks.append(current)
                current=""

            words = sentence.split()
            part=""

            for word in words:
                candidate = f"{part} {word}".strip()

                if len(candidate) > max_chars and part:
                    chunks.append(part)
                    part = word

                else:
                    part = candidate


            if part:
                current = part

            continue

        candidate = f"{current} {sentence}".strip()

        if len(candidate) <= max_chars:
            current = candidate
            continue

        if current:
            chunks.append(current)

        overlap_text = (
            current[-overlap:]
            if current and overlap
            else ""
        )

        current = f"{overlap_text} {sentence}".strip()

        if len(current) > max_chars:
            current=sentence

    if current: 
        chunks.append(current)

    return chunks


def make_chunk_id(
    source_type: str,
    record_id: str,
    section_ref: str,
    index: int,
) -> str:
    identity = (
        f"{source_type}|{record_id}|{section_ref}|{index}"
    )

    return sha256(identity.encode()).hexdigest(  )