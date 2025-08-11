def hex_to_binary(hex_str):
    return bin(int(hex_str, 16))[2:].zfill(len(hex_str) * 4)

def compute_lps(pattern):
    lps = [0] * len(pattern)
    length = 0
    i = 1
    
    while i < len(pattern):
        if pattern[i] == pattern[length]:
            length += 1
            lps[i] = length
            i += 1
        else:
            if length != 0:
                length = lps[length - 1]
            else:
                lps[i] = 0
                i += 1
    return lps

def count_pattern_occurrences(text, pattern):
    if not pattern:
        return 0
    
    lps = compute_lps(pattern)
    count = 0
    i = 0  # index for text
    j = 0  # index for pattern
    
    while i < len(text):
        if pattern[j] == text[i]:
            i += 1
            j += 1
            
            if j == len(pattern):
                count += 1
                j = lps[j - 1]
        else:
            if j != 0:
                j = lps[j - 1]
            else:
                i += 1
    return count

def main():
    hex_text = input().strip()
    hex_pattern = input().strip()

    binary_text = hex_to_binary(hex_text)
    binary_pattern = hex_to_binary(hex_pattern)

    count = count_pattern_occurrences(binary_text, binary_pattern)
    print(bin(count)[2:])

if __name__ == "__main__":
    main()