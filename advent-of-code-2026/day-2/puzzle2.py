with open("input-2.txt", "r", encoding="utf-8") as file:
    input = file.read().strip()
distance = 0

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
