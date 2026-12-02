with open("input-2.txt", "r", encoding="utf-8") as file:
    input = file.read().strip()
distance = 0

all_values = []

for i in range(len(input)):
    if input[i] == "r":
        all_values.append([1, input[i]])
    elif input[i] == "o":
        all_values.append([2, input[i]])
    
    elif input[i] == "y":
        all_values.append([3, input[i]])

    elif input[i] == "g":
        all_values.append([4, input[i]])

    elif input[i] == "y":
        all_values.append([5, input[i]])

    else:
        all_values.append([6, input[i]])

all_values = sorted(all_values)

input = ""
for i in range(len(all_values)):
    input = input.join(all_values[i][1])

print(input)
waypoint = "roygbv"

for i in range(10):
    waypoint += waypoint
print(waypoint)

for letter in input:
    key = waypoint[0]
    waypoint = waypoint[1:]
    index = waypoint.index(letter)
    distance += index + 1
    waypoint = waypoint[index:]

print(distance)
