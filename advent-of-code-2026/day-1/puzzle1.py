all_numbers = [[0,0]] 
input_numbers = []
count = 0
with open("input-1.txt", "r", encoding="utf-8") as file:
    for line in file:
        input_numbers.append(int(line.strip()))

for i in range(len(input_numbers)):
    for k in range(len(all_numbers)):
        if input_numbers[i] == all_numbers[k][1]:
            count += 1
            index = k
    if count > 1:
        all_numbers[index][1] += 1
    else:
        all_numbers.append([1, input_numbers[i]])
#for i in range(len(all_numbers)):
sorted(all_numbers)
print(all_numbers[0][1]*all_numbers[1][1]*all_numbers[2][1])
