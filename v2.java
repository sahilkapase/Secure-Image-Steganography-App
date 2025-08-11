import java.util.*;

public class Source {
    static List<List<Integer>> tree;
    static int[] tax;
    static int[][] journeys;
    static int n;

    public static void main(String[] args) {
        Scanner in = new Scanner(System.in);

        n = in.nextInt();
        int x = in.nextInt();
        in.nextInt(); // skip 2

        tree = new ArrayList<>();
        for (int i = 0; i < n; i++)
            tree.add(new ArrayList<>());

        for (int i = 0; i < x; i++) {
            int a = in.nextInt();
            int b = in.nextInt();
            tree.get(a).add(b);
            tree.get(b).add(a);
        }

        int y = in.nextInt();
        tax = new int[y];
        for (int i = 0; i < y; i++) {
            tax[i] = in.nextInt();
        }

        int z = in.nextInt();
        in.nextInt(); // skip 2
        journeys = new int[z][2];
        for (int i = 0; i < z; i++) {
            journeys[i][0] = in.nextInt();
            journeys[i][1] = in.nextInt();
        }

        // Precompute path nodes using BitSet
        BitSet[][] pathNodes = new BitSet[n][n];
        for (int i = 0; i < n; i++) {
            for (int j = i + 1; j < n; j++) {
                pathNodes[i][j] = getPathNodes(i, j);
                pathNodes[j][i] = (BitSet) pathNodes[i][j].clone(); // since it's an undirected tree
            }
        }

        int minTotal = Integer.MAX_VALUE;

        int totalCombinations = 1 << n;
        for (int mask = 0; mask < totalCombinations; mask++) {
            BitSet halved = new BitSet(n);
            boolean valid = true;

            for (int i = 0; i < n; i++) {
                if ((mask & (1 << i)) != 0) {
                    for (int neighbor : tree.get(i)) {
                        if ((mask & (1 << neighbor)) != 0) {
                            valid = false; // two adjacent nodes selected to halve
                            break;
                        }
                    }
                    if (!valid)
                        break;
                    halved.set(i);
                }
            }

            if (!valid)
                continue;

            int totalTax = 0;
            for (int[] journey : journeys) {
                BitSet path = pathNodes[journey[0]][journey[1]];
                int taxSum = 0;
                for (int i = 0; i < n; i++) {
                    if (path.get(i)) {
                        taxSum += halved.get(i) ? tax[i] / 2 : tax[i];
                    }
                }
                totalTax += taxSum;
            }

            minTotal = Math.min(minTotal, totalTax);
        }

        System.out.println(minTotal);
    }

    private static BitSet getPathNodes(int start, int end) {
        int[] parent = new int[n];
        Arrays.fill(parent, -1);
        Queue<Integer> queue = new LinkedList<>();
        queue.add(start);
        parent[start] = start;

        while (!queue.isEmpty()) {
            int current = queue.poll();
            for (int neighbor : tree.get(current)) {
                if (parent[neighbor] == -1) {
                    parent[neighbor] = current;
                    queue.add(neighbor);
                    if (neighbor == end)
                        break;
                }
            }
        }

        BitSet path = new BitSet(n);
        int current = end;
        while (current != start) {
            path.set(current);
            current = parent[current];
        }
        path.set(start);
        return path;
    }
}
