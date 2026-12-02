all_numbers = [[0,0]] 
input_numbers = []
total = 0
with open("input-1.txt", "r", encoding="utf-8") as file:
    for line in file:
        input_numbers.append(int(line.strip()))

for i in range(len(input_numbers)):
    total += 1
    count = 0
    for k in range(len(all_numbers)):
        if input_numbers[i] == all_numbers[k][1]:
            count += 1
            index = k
    if count > 1:
        all_numbers[index][0] += 1
    else:
        all_numbers.append([1, input_numbers[i]])
all_numbers = sorted(all_numbers, reverse=True)

print(all_numbers[1][0])

print(all_numbers[2][0])

#print(all_numbers)

print(total)

print(all_numbers[1][1]*all_numbers[2][1]*all_numbers[3][1])
