all_numbers = [[0,0]] 
input_numbers = []
with open("input-1.txt", "r", encoding="utf-8") as file:
    for line in file:
        input_numbers.append(int(line.strip()))

for i in range(len(input_numbers)):
    count = 0
    for k in range(len(all_numbers)):
        if input_numbers[i] == all_numbers[k][1]:
            count += 1
            all_numbers[k][0] += 1
            break
    if count >= 1:
        continue
    else:
        all_numbers.append([1, input_numbers[i]])
all_numbers = sorted(all_numbers, reverse=True)

print(all_numbers[0][1]*all_numbers[1][1]*all_numbers[2][1])
#this is for part I of day I

all_numbers = sorted(all_numbers)
print(all_numbers[1][1]*all_numbers[2][1]*all_numbers[3][1])
#this is for part II of day I
